"""Metric records projected from retained resource and storage collector artifacts.

reporting.trial_data loads this module for resource_metrics() and storage_metrics().
Missing, invalid and partially covered counters stay unavailable; a projection
never infers a zero or converts a unit.
"""
from __future__ import annotations

import math
from pathlib import Path
import sys

# reporting.trial_data loads this file before resource_collection's lazy
# resource_metrics imports run; keep the shared trace helpers importable.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'trace'))

ZFS_FIELDS = ('used', 'referenced', 'logicalused', 'logicalreferenced', 'usedbysnapshots',
              'usedbydataset', 'usedbychildren', 'usedbyrefreservation')


def number(value, *, signed=False):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and (signed or value >= 0) else None


def mapping(value):
    return value if isinstance(value, dict) else {}


def metric(value=None, unit='count', *, reason='missing_evidence', source=None, scope=None):
    return {'status': 'ok' if value is not None else 'unavailable', 'value': value, 'unit': unit,
            'reason_code': None if value is not None else reason, 'source': source, 'scope': scope}


def imported(value, unit, source, scope, *, signed=False):
    if not isinstance(value, dict) or value.get('status') != 'ok' or value.get('unit') != unit:
        return metric(unit=unit, reason='source_counter_unavailable_or_unit_mismatch', source=source, scope=scope)
    return metric(number(value.get('value'), signed=signed), unit, reason='invalid_numeric_counter', source=source, scope=scope)


def resource_metrics(data):
    result, lifetime_flags = {}, {}
    for name in ('openclaw', 'controller', 'sandbox', 'combined'):
        scope = (data or {}).get('scopes', {}).get(name, {})
        base = 'resource-metrics.json:scopes.' + name
        result[name + '.cgroup_cpu_seconds'] = imported(scope.get('cgroup_cpu_seconds'), 'seconds', base,
            'declared isolated domains; combined may be unavailable without invalidating other domains')
        for field in ('cgroup_cpu_user_seconds', 'cgroup_cpu_system_seconds'):
            result[name + '.' + field] = imported(scope.get(field), 'seconds', base,
                'same native cpu.stat read; isolated birth-bound cgroup domain decomposition; absent/invalid buckets unavailable')
        result[name + '.sampled_process_cpu_seconds'] = imported(scope.get('sampled_process_cpu_seconds'), 'seconds', base,
            'sampled PID CPU lower bound, may miss short-lived children')
        result[name + '.sampled_peak_rss_bytes'] = imported(scope.get('sampled_peak_process_rss_bytes'), 'bytes', base,
            'simultaneous sampled process RSS sum; shared pages counted per process; not PSS/exact peak')
        owned = scope.get('owned_container_lifetime', {})
        containers = owned.get('containers', {})
        qualified = bool(containers) and owned.get('cpu_seconds', {}).get('status') == 'ok' and all(record.get('completion') == 'final_sample_preserved'
            and record.get('reason') is None and record.get('cpu_seconds', {}).get('status') == 'ok'
            for record in containers.values())
        lifetime_flags[name] = qualified
        # combined is the same qualified Docker set, not a full workload total.
        result[name + '.owned_lifetime_cpu_seconds'] = imported(owned.get('cpu_seconds') if qualified else None,
            'seconds', base, 'qualified Docker lifetimes only; combined duplicates sandbox; never sum both')
        result[name + '.owned_lifetime_memory_peak_bytes'] = imported(owned.get('memory_peak_bytes') if qualified else None,
            'bytes', base, 'native cgroup memory.peak includes charged cache/kernel memory; not RSS; peaks not additive')
        for field in ('cpu_user_seconds', 'cpu_system_seconds'):
            qualified_split = qualified and mapping(owned.get(field)).get('status') == 'ok'
            result[name + '.owned_lifetime_' + field] = imported(owned.get(field) if qualified_split else None,
                'seconds', base, 'qualified Docker lifetimes; same cpu.stat split counters; not a process sampling fallback')
        for index, record in enumerate(containers.values()):
            completed = record.get('completion') == 'final_sample_preserved' and record.get('reason') is None
            for field, unit in (('cpu_seconds', 'seconds'), ('memory_peak_bytes', 'bytes')):
                result[name + '.owned_container_' + str(index) + '.' + field] = imported(record.get(field) if completed else None,
                    unit, base, 'individual qualified Docker lifetime; memory peaks are not additive')
        for path_index, domain in enumerate(scope.get('cgroups', {}).values()):
            result[name + '.domain_' + str(path_index) + '.memory_peak_bytes'] = imported(domain.get('memory_peak_bytes'),
                'bytes', base, 'individual cgroup native memory.peak; never add lifetime peaks')
    sampling = (data or {}).get('sampling', {})
    result['sampling.interval_seconds'] = metric(number(sampling.get('interval_seconds')), 'seconds', source='resource-metrics.json')
    result['sampling.max_gap_seconds'] = metric((number(sampling.get('max_observed_gap_ns')) or 0) / 1e9
        if number(sampling.get('max_observed_gap_ns')) is not None else None, 'seconds', source='resource-metrics.json')
    result['instrumentation.sampling_cpu_seconds'] = metric(number(sampling.get('collector_sampling_cpu_ns')) / 1e9
        if number(sampling.get('collector_sampling_cpu_ns')) is not None else None, 'seconds',
        source='resource-metrics.json', scope='subset of recorder process CPU; do not add to recorder CPU')
    guest = (data or {}).get('whole_guest', {})
    guest_scope = 'whole Linux guest includes recorder, daemons, kernel workers and background; diagnostic only, never add to components'
    for field in ('user_seconds', 'nice_seconds', 'system_seconds', 'idle_seconds', 'iowait_seconds', 'irq_seconds', 'softirq_seconds', 'steal_seconds', 'busy_seconds'):
        result['guest_diagnostic.cpu.' + field] = imported(guest.get('cpu', {}).get(field), 'seconds', 'resource-metrics.json:whole_guest', guest_scope)
    result['guest_diagnostic.cpu_count'] = imported(guest.get('cpu_count'), 'count', 'resource-metrics.json:whole_guest', guest_scope)
    for field in ('mem_total_bytes', 'last_mem_available_bytes', 'minimum_mem_available_bytes', 'sampled_peak_total_minus_available_bytes'):
        result['guest_diagnostic.memory.' + field] = imported(guest.get('memory', {}).get(field), 'bytes', 'resource-metrics.json:whole_guest',
            guest_scope + '; MemTotal-MemAvailable pressure estimate, not RSS')
    for field in ('last_size_bytes', 'sampled_peak_size_bytes'):
        result['guest_diagnostic.arc.' + field] = imported(guest.get('zfs_arc', {}).get(field), 'bytes', 'resource-metrics.json:whole_guest',
            'optional ARC native size gauge; already contributes to guest pressure, not additive')
    return result, lifetime_flags


def storage_metrics(data):
    data = mapping(data)
    result = {}
    for point in ('initial', 'final'):
        snapshot = mapping(data.get(point))
        for name, value in mapping(snapshot.get('per_run')).items():
            if not isinstance(value,dict) or value.get('unit') not in ('bytes','ratio'):
                continue
            observed = imported(value,value['unit'],'storage-metrics.json',value.get('scope'),signed=True)
            observed.update({key:value.get(key) for key in ('basis','measurement_method','sampled_monotonic_ns','exact_physical',
                'reported_allocation_basis','operand_provenance')})
            for key in ('comparison_kind','accounting_revision'):
                observed[key]=value.get(key) or mapping(snapshot.get('per_run')).get(key) or data.get(key)
            if observed.get('value') is None:
                observed['reason_code'] = value.get('reason') or observed.get('reason_code')
            result[point+'.per_run.'+name] = observed
        for purpose,declaration in mapping(snapshot.get('purpose_groups')).items():
            for membership in ('current','retained'):
                for field in ('logical_content_bytes','inode_allocated_bytes'):
                    result[point+'.purpose.'+purpose+'.'+membership+'.'+field]=imported(
                        mapping(declaration.get(membership)).get(field),'bytes','storage-metrics.json',
                        'nonadditive purpose directory/path observation; shared inode references do not partition native allocation')
        domains=mapping(snapshot.get('native_domains'))
        for name,value in mapping(domains.get('components')).items():
            result[point+'.domain.'+name]=imported(value,'bytes','storage-metrics.json',
                'same boundary occupied native domain decomposition; reservations separate; external union counts inode once')
        for name,value in mapping(mapping(snapshot.get('per_run')).get('filesystem_only')).items():
            if isinstance(value,dict) and value.get('unit') in ('bytes','ratio'):
                result[point+'.filesystem_only.'+name]=imported(value,value['unit'],'storage-metrics.json',
                    'filesystem-only native ZFS accounting; excludes external process recovery and metadata',signed=True)
        for group in ('logical_tree', 'allocated_domain'):
            value = mapping(snapshot.get(group))
            for name in ('logical_content_bytes', 'inode_allocated_bytes', 'exclusive_physical_bytes'):
                result[point + '.' + group + '.' + name] = imported(value.get(name), 'bytes', 'storage-metrics.json',
                    'regular-file st_size per path' if name == 'logical_content_bytes' else
                    'inode st_blocks*512 deduplicated by device/inode; not exclusive/shared extent ownership')
        native = mapping(mapping(snapshot.get('allocated_domain')).get('native_partitions'))
        components = mapping(native.get('components'))
        for role in ('base', 'controller', 'scope_control'):
            result[point + '.native.' + role + '.inode_allocated_bytes'] = imported(
                mapping(components.get(role)).get('inode_allocated_bytes'), 'bytes', 'storage-metrics.json',
                'same allocated-domain inode ledger; cross-partition hardlinks invalidate decomposition; not exclusive extents')
        for field in ('baseline_lower_bytes', 'sidecar_bytes', 'persistent_layers_bytes', 'frozen_layers_bytes'):
            result[point + '.native.' + field] = imported(mapping(native.get('subsets')).get(field), 'bytes',
                'storage-metrics.json', 'inode-deduplicated native base subsets; non-additive; frozen excludes pointer-verified active upper')
        for name in ZFS_FIELDS:
            value = mapping(mapping(snapshot.get('zfs')).get('properties')).get(name)
            result[point + '.zfs.' + name] = imported(value, 'bytes', 'storage-metrics.json',
                'native ZFS dataset property; add only proved disjoint external owned storage, never overlapping properties')
    for name,value in mapping(mapping(data.get('harness_records')).get('tree')).items():
        if isinstance(value,dict) and value.get('unit') == 'bytes':
            result['harness_records.'+name]=imported(value,'bytes','storage-metrics.json',
                'existing trial-owned harness records at final reporting boundary; excluded from native retained/current totals')
    for name in ('logical_content_delta_bytes', 'inode_allocated_delta_bytes', 'isolated_domain_inode_allocated_delta_bytes'):
        value = (data or {}).get(name)
        if name.startswith('isolated') and (data or {}).get('isolated_domain') is not True:
            value = None
        result[name] = imported(value, 'bytes', 'storage-metrics.json', 'net begin/end change; not cumulative write bytes', signed=True)
    for name in ZFS_FIELDS:
        value = (data or {}).get('isolated_domain_zfs_delta_bytes', {}).get(name)
        if (data or {}).get('isolated_domain') is not True:
            value = None
        result['isolated_domain_zfs_delta_bytes.' + name] = imported(value, 'bytes', 'storage-metrics.json',
            'isolated native ZFS dataset property net delta; not exclusive extents; overlapping properties are nonadditive', signed=True)
    return result
