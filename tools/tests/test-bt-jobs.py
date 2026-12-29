#!/usr/bin/env python3
"""Exercise the 23G90 Bluetooth startup subscriptions in mkjobs --rest, without devices."""
import argparse
from copy import deepcopy
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / 'userland/mkjobs.py'
CLIENTS = {
    'com.apple.bluetoothuserd': ('/usr/libexec/bluetoothuserd', 'com.apple.bluetoothuser.xpc'),
    'com.apple.cloudpaird': ('/usr/libexec/audioaccessoryd', 'com.apple.AudioAccessoryServices'),
}
NOTIFY = 'com.apple.notifyd.matching'
START = 'com.apple.bluetooth.daemonStarted'
EXPECTED = {NOTIFY: {START: {'Notification': START}}}


def client(label):
    path, service = CLIENTS[label]
    events = deepcopy(EXPECTED)
    for name in ('com.apple.icloudpairing.idslaunchnotification', 'CKIdentityUpdateNotification',
                 'com.apple.kvs.store-did-change.com.apple.bluetooth.cloud.settings',
                 'com.apple.system.hostname', 'com.apple.bluetooth.daemonStarted.other'):
        events[NOTIFY][name] = {'Notification': name}
    events['com.apple.bluetooth.discovery'] = {
        'NearbyAudioAccessory': {'bleRSSIThresholdHint': -50,
                                 'discoveryFlags': ['WxStatus', 'AccessoryStatus'],
                                 'label': 'NearbyAudioAccessory'}}
    return dict(Label=label, Program=path, ProgramArguments=[path], LaunchEvents=events,
                MachServices={service: True}, KeepAlive=True, RunAtLoad=True)


def generate(jobs, enabled=True):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        daemons = root / 'System/Library/LaunchDaemons'
        daemons.mkdir(parents=True)
        out = root / 'jobs'
        for label, job in jobs.items():
            (daemons / f'{label}.plist').write_bytes(plistlib.dumps(job))
            program = job['Program']
            assert program.startswith('/usr/libexec/') and '..' not in program
            executable = root / program.lstrip('/')
            executable.parent.mkdir(parents=True, exist_ok=True)
            executable.touch()
        env = dict(os.environ, ALLOW='audio bluetooth' if enabled else 'audio')
        subprocess.run([sys.executable, str(SCRIPT), '--rest', str(root), str(out)],
                       stdout=subprocess.DEVNULL, env=env, check=True)
        return {label: plistlib.loads((out / f'{label}.plist').read_bytes())
                for label in jobs if (out / f'{label}.plist').is_file()}


class BluetoothJobs(unittest.TestCase):
    def check_clients(self, jobs):
        original = deepcopy(jobs)
        result = generate(jobs)
        self.assertEqual(result.keys(), CLIENTS.keys())
        for label, job in result.items():
            with self.subTest(label=label):
                self.assertEqual(job.get('LaunchEvents'), EXPECTED)
                for key in ('Label', 'Program', 'ProgramArguments', 'MachServices'):
                    self.assertEqual(job[key], original[label][key])
                self.assertNotIn('KeepAlive', job)
                self.assertNotIn('RunAtLoad', job)

    def test_only_original_daemon_started(self):
        self.check_clients({label: client(label) for label in CLIENTS})

    def test_bluetooth_off(self):
        result = generate({label: client(label) for label in CLIENTS}, enabled=False)
        self.assertNotIn('com.apple.bluetoothuserd', result)
        self.assertNotIn('LaunchEvents', result['com.apple.cloudpaird'])

    def test_do_not_synthesize_or_expand(self):
        for item in (None, {}, 'invalid', {'Notification': 'different'},
                     {'Notification': START, 'Other': True},
                     {'#IfFeatureFlagEnabled': 'Absent/Flag', '#Then': {'Notification': START}}):
            jobs = {label: client(label) for label in CLIENTS}
            for job in jobs.values():
                if item is None:
                    del job['LaunchEvents'][NOTIFY][START]
                else:
                    job['LaunchEvents'][NOTIFY][START] = item
            with self.subTest(criteria=item):
                result = generate(jobs)
                self.assertEqual(result.keys(), CLIENTS.keys())
                for job in result.values():
                    self.assertNotIn('LaunchEvents', job)

    def test_only_matching_client_jobs(self):
        for key, value in (('Label', 'com.apple.unrelated'),
                           ('Program', '/usr/libexec/other'),
                           ('ProgramArguments', ['/usr/libexec/other']),
                           ('MachServices', {'unrelated': True})):
            jobs = {label: dict(client(label), **{key: value}) for label in CLIENTS}
            with self.subTest(field=key):
                result = generate(jobs)
                self.assertEqual(result.keys(), CLIENTS.keys())
                for job in result.values():
                    self.assertNotIn('LaunchEvents', job)

    def test_unrelated_notifications_and_xpc_activity(self):
        prototype = client('com.apple.cloudpaird')
        unrelated = dict(deepcopy(prototype), Label='com.apple.other')
        activity = {'com.apple.xpc.activity': {'other': {'Interval': 3600}}}
        for job in (unrelated, prototype):
            job['LaunchEvents'].update(activity)
        result = generate({unrelated['Label']: unrelated, prototype['Label']: prototype})
        self.assertEqual(result[unrelated['Label']]['LaunchEvents'], activity)
        self.assertEqual(result[prototype['Label']]['LaunchEvents'], {**activity, **EXPECTED})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mkjobs', type=Path, default=SCRIPT)
    parser.add_argument('--native-plists', type=Path, help='optional 23G90 LaunchDaemons directory')
    args = parser.parse_args()
    SCRIPT = args.mkjobs
    if args.native_plists:
        native = {}
        for label, (program, _) in CLIENTS.items():
            source = args.native_plists / f'{label}.plist'
            if not 0 < source.stat().st_size <= 65536:
                raise ValueError(f'unexpected native plist size: {label}')
            job = plistlib.loads(source.read_bytes())
            if job.get('Program') != program or job.get('Label') != label:
                raise ValueError(f'unexpected native client: {label}')
            native[label] = job
        BluetoothJobs().check_clients(native)
        print('PASS: two native client plists; only their original Bluetooth startup match retained')
    unittest.main(argv=[sys.argv[0]])
