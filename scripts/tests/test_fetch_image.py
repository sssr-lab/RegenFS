"""scripts/fetch-image.py against a synthetic registry: platform selection in an image index."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import runpy
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import urllib.request

SCRIPT = Path(__file__).resolve().parents[1] / 'fetch-image.py'
OCI_INDEX, OCI_IMAGE = 'application/vnd.oci.image.index.v1+json', 'application/vnd.oci.image.manifest.v1+json'
LIST, DOCKER_IMAGE = 'application/vnd.docker.distribution.manifest.list.v2+json', 'application/vnd.docker.distribution.manifest.v2+json'


def digest(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


class Response(io.BytesIO):
    status = 200


class Registry:
    """Manifests and blobs by digest (and tag); records every path requested."""

    def __init__(self):
        self.content, self.requested = {}, []

    def put(self, data, *names):
        data = data if isinstance(data, bytes) else json.dumps(data).encode()
        for name in (digest(data), *names):
            self.content[name] = data
        return digest(data), len(data)

    def image(self, arch, media=OCI_IMAGE, variant=None):
        config = self.put({'os': 'linux', 'architecture': arch, 'rootfs': {'type': 'layers'}})
        layers = [self.put(('%s layer %d' % (arch, i)).encode()) for i in range(2)]
        manifest = {'schemaVersion': 2, 'mediaType': media,
                    'config': {'mediaType': 'application/vnd.oci.image.config.v1+json', 'digest': config[0], 'size': config[1]},
                    'layers': [{'mediaType': 'application/vnd.oci.image.layer.v1.tar+gzip', 'digest': d, 'size': s} for d, s in layers]}
        d, s = self.put(manifest)
        platform = dict(os='linux', architecture=arch, **({'variant': variant} if variant else {}))
        return {'mediaType': media, 'digest': d, 'size': s, 'platform': platform}

    def attestation(self, image):
        config = self.put({'architecture': 'unknown', 'os': 'unknown'})
        layer = self.put(b'in-toto ' + image['digest'].encode())
        d, s = self.put({'schemaVersion': 2, 'mediaType': OCI_IMAGE,
                         'config': {'mediaType': 'application/vnd.oci.image.config.v1+json', 'digest': config[0], 'size': config[1]},
                         'layers': [{'mediaType': 'application/vnd.in-toto+json', 'digest': layer[0], 'size': layer[1]}]})
        return {'mediaType': OCI_IMAGE, 'digest': d, 'size': s, 'platform': {'os': 'unknown', 'architecture': 'unknown'},
                'annotations': {'vnd.docker.reference.type': 'attestation-manifest', 'vnd.docker.reference.digest': image['digest']}}

    def urlopen(self, request, timeout=None):
        if isinstance(request, str):
            return Response(json.dumps({'token': 't'}).encode())
        path = request.full_url.split('/v2/', 1)[1].split('/', 2)[-1]
        kind, name = path.split('/', 1)
        self.requested.append(path)
        return Response(self.content[name])


def fetch(registry, reference, host='docker.io', repository='library/debian'):
    """Run the script; (provenance, tar members, exit message or None)."""
    with tempfile.TemporaryDirectory() as directory, \
            mock.patch.object(urllib.request, 'urlopen', registry.urlopen), \
            mock.patch.object(sys, 'argv', ['fetch-image.py', host, repository, reference, directory]), \
            contextlib.redirect_stdout(io.StringIO()):
        try:
            runpy.run_path(str(SCRIPT), run_name='__main__')
        except SystemExit as exit:
            return None, None, str(exit)
        with tarfile.open(Path(directory, 'image.tar')) as archive:
            members = {m.name: archive.extractfile(m).read() for m in archive.getmembers() if m.isfile()}
        return json.loads(Path(directory, 'provenance.json').read_text()), members, None


class FetchImageTests(unittest.TestCase):
    def multi(self, index_media=OCI_INDEX, image_media=OCI_IMAGE):
        registry = Registry()
        amd64, arm64 = registry.image('amd64', image_media), registry.image('arm64', image_media, 'v8')
        entries = [arm64, amd64, registry.attestation(amd64), registry.attestation(arm64)]
        top = registry.put({'schemaVersion': 2, 'mediaType': index_media, 'manifests': entries}, 'trixie-slim')
        return registry, top[0], amd64, arm64, entries

    def test_a_multi_platform_index_yields_its_linux_amd64_image_only(self):
        # debian:trixie-slim@sha256:62bd423a... lists every platform; before the
        # fix this exited with "index lists another platform".
        for index_media, image_media in ((OCI_INDEX, OCI_IMAGE), (LIST, DOCKER_IMAGE)):
            with self.subTest(index=index_media):
                registry, top, amd64, arm64, entries = self.multi(index_media, image_media)
                provenance, members, error = fetch(registry, top)
                self.assertIsNone(error)
                self.assertEqual((provenance['reference'], provenance['manifest_digest'], provenance['index_digest']),
                                 ('docker.io/library/debian@' + top, top, top))
                self.assertEqual((provenance['platform_manifest_digest'], provenance['platform']),
                                 (amd64['digest'], {'os': 'linux', 'architecture': 'amd64'}))
                arm64_blobs = {arm64['digest'], *(item['digest'] for item in [json.loads(registry.content[arm64['digest']])['config'],
                                                                               *json.loads(registry.content[arm64['digest']])['layers']])}
                self.assertFalse(arm64_blobs & {path.split('/', 1)[1] for path in registry.requested})
                self.assertFalse(entries[3]['digest'] in str(registry.requested))  # arm64's attestation
                stored = {name.split('/')[-1] for name in members if name.startswith('blobs/')}
                self.assertIn(top.split(':')[1], stored)
                self.assertIn(amd64['digest'].split(':')[1], stored)
                self.assertIn(entries[2]['digest'].split(':')[1], stored)  # amd64's attestation, as docker save keeps it
                self.assertFalse({d.split(':')[1] for d in arm64_blobs} & stored)
                index = json.loads(members['index.json'])['manifests'][0]
                self.assertEqual((index['digest'], index['annotations']), (top, {'io.containerd.image.name': 'docker.io/library/debian@' + top}))
                self.assertEqual(json.loads(members['manifest.json'])[0]['RepoTags'], [])

    def test_no_or_several_linux_amd64_images_are_refused_not_guessed(self):
        registry = Registry()
        plain, v3 = registry.image('amd64'), registry.image('amd64', variant='v3')
        top = registry.put({'schemaVersion': 2, 'mediaType': OCI_INDEX, 'manifests': [plain, v3]})[0]
        self.assertRegex(fetch(registry, top)[2], '2 linux/amd64 images.*v3')
        registry = Registry()
        top = registry.put({'schemaVersion': 2, 'mediaType': OCI_INDEX, 'manifests': [registry.image('arm64')]})[0]
        self.assertRegex(fetch(registry, top)[2], '0 linux/amd64 images')
        self.assertEqual(registry.requested, ['manifests/' + top])  # nothing else fetched

    def test_a_digest_reference_must_match_the_fetched_manifest(self):
        registry, top, *_ = self.multi()
        registry.content['sha256:' + '0' * 64] = registry.content[top]
        self.assertRegex(fetch(registry, 'sha256:' + '0' * 64)[2], 'manifest digest mismatch')

    def test_a_tag_of_a_single_platform_manifest_or_amd64_index_is_fetched_as_before(self):
        registry = Registry()
        image = registry.image('amd64')
        registry.content['v4'] = registry.content[image['digest']]
        provenance, members, error = fetch(registry, 'v4', host='ghcr.io', repository='o/lua')
        self.assertIsNone(error)
        self.assertEqual((provenance['reference'], provenance['manifest_digest'], provenance['platform_manifest_digest'],
                          provenance['index_digest'], provenance['platform']),
                         ('ghcr.io/o/lua:v4', image['digest'], image['digest'], None, {'os': 'linux', 'architecture': 'amd64'}))
        index = json.loads(members['index.json'])['manifests'][0]
        self.assertEqual(index['annotations'], {'io.containerd.image.name': 'ghcr.io/o/lua:v4', 'org.opencontainers.image.ref.name': 'v4'})
        self.assertEqual(json.loads(members['manifest.json'])[0]['RepoTags'], ['ghcr.io/o/lua:v4'])
        # An index of one linux/amd64 image and its attestation keeps both, in index order.
        registry = Registry()
        image = registry.image('amd64')
        entries = [image, registry.attestation(image)]
        top = registry.put({'schemaVersion': 2, 'mediaType': OCI_INDEX, 'manifests': entries}, 'v5')[0]
        provenance, members, error = fetch(registry, 'v5', host='ghcr.io', repository='o/lua')
        self.assertIsNone(error)
        self.assertEqual([p for p in registry.requested if p.startswith('manifests/')],
                         ['manifests/v5', 'manifests/' + image['digest'], 'manifests/' + entries[1]['digest']])
        self.assertEqual((provenance['manifest_digest'], provenance['index_digest'], provenance['platform']),
                         (top, top, {'os': 'linux', 'architecture': 'amd64'}))


if __name__ == '__main__':
    unittest.main()
