#!/usr/bin/env python3
"""Fetch one public registry image as an unmodified OCI image layout tar.

Usage: fetch-image.py REGISTRY REPOSITORY TAG OUTPUT_DIR   (REGISTRY ghcr.io, docker.io, ...)
TAG may also be a digest (sha256:...), which the fetched top-level manifest
must match. The registry's own manifest bytes, the configs and the compressed
layers are downloaded (layers in parallel, resumable, each sha256-verified)
and stored as an uncompressed OCI image layout tar whose index names the
original top-level manifest, as `docker save` writes it. `docker load` with
the containerd image store then yields the same image ID (the top-level
digest) as a pull; the docker-archive manifest.json in the same tar serves
the classic store (ID = config digest). When the top-level manifest is an
image index (OCI index or Docker manifest list), its one linux/amd64 image is
selected, with the attestation manifests that refer to it, as `docker save
--platform linux/amd64` keeps them; any other platform is listed in the index
but not fetched. No linux/amd64 image, or more than one (variants included),
is an error rather than a guess. provenance.json records the digests: the
index's, the selected image manifest's and its platform.
"""
import concurrent.futures
import hashlib
import io
import json
import os
import sys
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path

registry, repository, tag, output = sys.argv[1], sys.argv[2], sys.argv[3], Path(sys.argv[4])
blobs = output / 'blobs'
blobs.mkdir(parents=True, exist_ok=True)
IMAGE = ('application/vnd.docker.distribution.manifest.v2+json', 'application/vnd.oci.image.manifest.v1+json')
INDEX = ('application/vnd.docker.distribution.manifest.list.v2+json', 'application/vnd.oci.image.index.v1+json')
DOCKER_HUB = registry in ('docker.io', 'registry-1.docker.io')
API = 'registry-1.docker.io' if DOCKER_HUB else registry
BY_DIGEST = tag.startswith('sha256:')
REFERENCE = ('docker.io/' if DOCKER_HUB else registry + '/') + repository + ('@' if BY_DIGEST else ':') + tag


def token():
    url = (f'https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repository}:pull' if DOCKER_HUB
           else f'https://{registry}/token?scope=repository:{repository}:pull')
    with urllib.request.urlopen(url, timeout=30) as response:
        return json.load(response)['token']


def get(path, accept=None, start=0):
    headers = {'Authorization': 'Bearer ' + token()}
    if accept:
        headers['Accept'] = accept
    if start:
        headers['Range'] = f'bytes={start}-'
    return urllib.request.urlopen(urllib.request.Request(f'https://{API}/v2/{repository}/{path}', headers=headers), timeout=60)


def log(message):
    print(time.strftime('%H:%M:%S'), message, flush=True)


def manifest(reference, expected=None):
    with get('manifests/' + reference, ','.join(IMAGE + INDEX)) as response:
        raw = response.read()
    digest = 'sha256:' + hashlib.sha256(raw).hexdigest()
    if expected and digest != expected:
        raise SystemExit('manifest digest mismatch: ' + expected)
    (blobs / digest.replace(':', '_')).write_bytes(raw)
    return raw, digest, json.loads(raw)


def attestation(entry):
    return entry.get('annotations', {}).get('vnd.docker.reference.type') == 'attestation-manifest'


top_raw, top_digest, top = manifest(tag, tag if BY_DIGEST else None)
children, platform = [], None
if top.get('mediaType') in INDEX:
    amd64 = [entry for entry in top['manifests'] if not attestation(entry) and
             (entry.get('platform', {}).get('os'), entry.get('platform', {}).get('architecture')) == ('linux', 'amd64')]
    if len(amd64) != 1:
        raise SystemExit('index lists %d linux/amd64 images: %s' % (len(amd64), json.dumps([e.get('platform') for e in amd64])))
    selected, platform = amd64[0]['digest'], amd64[0]['platform']
    for entry in top['manifests']:
        # The selected image and the attestations that refer to it, in index order.
        if entry is amd64[0] or attestation(entry) and \
                entry.get('annotations', {}).get('vnd.docker.reference.digest', selected) == selected:
            _, digest, parsed = manifest(entry['digest'], entry['digest'])
            if parsed.get('mediaType', entry['mediaType']) not in IMAGE:
                raise SystemExit('nested index is not supported')
            children.append((digest, parsed, attestation(entry)))
elif top.get('mediaType') in IMAGE:
    children.append((top_digest, top, False))
else:
    raise SystemExit('unexpected manifest type: ' + str(top.get('mediaType')))
images = [(digest, parsed) for digest, parsed, attestation in children if not attestation]
if len(images) != 1:
    raise SystemExit('expected exactly one linux/amd64 image, found %d' % len(images))
image_digest, image = images[0]
items = list({item['digest']: item for _, parsed, _ in children for item in [parsed['config'], *parsed['layers']]}.values())
log(f'{len(image["layers"])} layers, {sum(item["size"] for item in items) / 1e9:.2f} GB in {len(children)} manifest(s)')


def fetch(item):
    digest, size = item['digest'], item['size']
    target = blobs / digest.replace(':', '_')
    for attempt in range(1000):
        have = target.stat().st_size if target.exists() else 0
        if have == size:
            break
        try:
            with get('blobs/' + digest, start=have) as response, target.open('ab') as out:
                if have and response.status != 206:
                    out.truncate(0)
                while chunk := response.read(1 << 20):
                    out.write(chunk)
        except (urllib.error.URLError, OSError, TimeoutError) as error:
            log(f'{digest[:19]} retry {attempt}: {error}')
            time.sleep(min(30, 2 + attempt))
    value = hashlib.sha256()
    with target.open('rb') as stream:
        while chunk := stream.read(1 << 20):
            value.update(chunk)
    if 'sha256:' + value.hexdigest() != digest:
        target.unlink()
        raise SystemExit('digest mismatch: ' + digest)
    log(f'{digest[:19]} verified ({size / 1e6:.0f} MB)')
    return target


with concurrent.futures.ThreadPoolExecutor(6) as pool:
    list(pool.map(fetch, items))
config = json.loads((blobs / image['config']['digest'].replace(':', '_')).read_text())
if (config.get('os'), config.get('architecture')) != ('linux', 'amd64'):
    raise SystemExit('image is not linux/amd64')
archive = output / 'image.tar'


def as_root(info):
    """Members owned by root, as docker save writes them; a rootless loader cannot chown to the fetcher."""
    info.uid = info.gid = 0
    info.uname = info.gname = 'root'
    return info


blob = lambda digest: 'blobs/sha256/' + digest.split(':')[1]
# A digest reference names no tag: the classic store loads it untagged, by its config digest.
names = {'io.containerd.image.name': REFERENCE} if BY_DIGEST else \
    {'io.containerd.image.name': REFERENCE, 'org.opencontainers.image.ref.name': tag}
index = json.dumps({'schemaVersion': 2, 'manifests': [{
    'mediaType': top['mediaType'], 'digest': top_digest, 'size': len(top_raw), 'annotations': names}]}).encode()
legacy = json.dumps([{'Config': blob(image['config']['digest']), 'RepoTags': [] if BY_DIGEST else [REFERENCE],
                      'Layers': [blob(layer['digest']) for layer in image['layers']]}]).encode()
with tarfile.open(archive.with_suffix('.tar.partial'), 'w') as out:
    for name, data in (('oci-layout', b'{"imageLayoutVersion":"1.0.0"}'), ('index.json', index), ('manifest.json', legacy)):
        info = tarfile.TarInfo(name); info.size = len(data); out.addfile(info, io.BytesIO(data))
    for digest in dict.fromkeys([top_digest, *(digest for digest, _, _ in children), *(item['digest'] for item in items)]):
        out.add(blobs / digest.replace(':', '_'), arcname=blob(digest), filter=as_root)
os.replace(archive.with_suffix('.tar.partial'), archive)
provenance = dict(reference=REFERENCE, manifest_digest=top_digest, manifest_media_type=top['mediaType'],
                  index_digest=top_digest if top['mediaType'] in INDEX else None,
                  platform_manifest_digest=image_digest,
                  platform=platform or dict(os=config['os'], architecture=config['architecture']),
                  config_digest=image['config']['digest'],
                  layers=[layer['digest'] for layer in image['layers']],
                  archive=archive.name, archive_bytes=archive.stat().st_size,
                  fetched_at=time.strftime('%Y-%m-%dT%H:%M:%S%z'))
(output / 'provenance.json').write_text(json.dumps(provenance, indent=2) + '\n')
log('done: ' + json.dumps(provenance)[:300])
