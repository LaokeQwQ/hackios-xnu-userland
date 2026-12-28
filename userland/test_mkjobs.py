#!/usr/bin/env python3
"""Check that on-demand jobs retain separate filenames and Mach services."""
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest


class JobGenerationTest(unittest.TestCase):
    def test_build_rest_flag_is_strict(self):
        # Run just the option parsing and the real invocation with a recorder
        # in place of mkjobs. Never build a root, start a daemon or use a device.
        script = Path(__file__).with_name('build.sh').read_text(encoding='utf-8')
        parse = script[script.index('case "${REST-'):].split('esac', 1)[0] + 'esac'
        call, = [line for line in script.splitlines() if './mkjobs.py ' in line]
        command = parse + '\n' + call.replace('./mkjobs.py ', 'printf "%s\\n" ')
        import shutil
        shell = shutil.which('bash')
        if os.name == 'nt':
            git = shutil.which('git')
            bash = Path(git).parents[1] / 'bin' / 'bash.exe' if git else None
            shell = str(bash) if bash and bash.is_file() else None
        if not shell:
            self.skipTest('requires Bash to execute the userland build argument check')
        for value in (None, '0', '1', '', 'yes', '2'):
            with self.subTest(rest=value):
                env = dict(os.environ, IOS='ios', VOLUME='', IOS_JOBS='example.a example.b')
                env.pop('REST', None)
                if value is not None:
                    env['REST'] = value
                result = subprocess.run([shell, '--noprofile', '--norc', '-c', command],
                                        env=env, capture_output=True, text=True, timeout=10)
                if value not in (None, '0', '1'):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('REST must be 0 or 1', result.stderr)
                    self.assertEqual(result.stdout, '')
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    prefix = ['--rest'] if value == '1' else []
                    self.assertEqual(result.stdout.splitlines(),
                                     prefix + ['ios/rootfs', 'root/LaunchDaemons', 'example.a', 'example.b'])

    def test_system_keybag_services(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            daemons = root / 'System/Library/LaunchDaemons'
            daemons.mkdir(parents=True)
            binary = root / 'usr/libexec/keybagd'
            binary.parent.mkdir(parents=True)
            binary.touch()
            label = 'com.apple.mobile.keybagd'
            services = {label + '.mach': True, label + '.xpc': True}
            job = dict(Label=label, ProgramArguments=['/usr/libexec/keybagd', '-t', '15'],
                       MachServices=services, OnDemand=True, RunAtLoad=True)
            name = label + '.plist'
            (daemons / name).write_bytes(plistlib.dumps(job))
            dest = root / 'jobs'
            subprocess.run([sys.executable, str(Path(__file__).with_name('mkjobs.py')), '--rest',
                            str(root), str(dest)], check=True, env=dict(os.environ, ALLOW=''),
                           stdout=subprocess.DEVNULL)
            generated = plistlib.loads((dest / name).read_bytes())
            self.assertEqual(generated['MachServices'], services)
            self.assertEqual(generated['ProgramArguments'], job['ProgramArguments'])

    def test_wireless_accessory_jobs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            daemons = root / 'System/Library/LaunchDaemons'
            daemons.mkdir(parents=True)
            binary = root / 'usr/libexec/worker'
            binary.parent.mkdir(parents=True)
            binary.touch()
            out = root / 'jobs'
            bt = 'com.apple.bluetooth.connections'
            notify = 'com.apple.notifyd.matching'
            match = 'com.apple.accessoryd.btServiceMatching'
            attached = {'com.apple.carkit.carplay-attached': {'Notification': 'com.apple.carkit.carplay-attached'}}
            changed = 'com.apple.carkit.capabilities-changed'
            car_notifications = {**attached, changed: {'Notification': changed}}
            car = {'CarPlay': {'serviceUUIDs': ['test-service']}}
            transport = {match: {'service': {'IOMatchLaunchStream': True}}}
            expected = {'accessoryd': transport, 'caraccessoryd': {notify: attached},
                        'carkitd': {bt: car, notify: car_notifications}, 'other': {}}
            notifications = dict(car_notifications)
            for other in ('com.apple.locationd.vehicle.connected', 'com.apple.locationd.vehicle.disconnected',
                          'com.apple.vehiclePolicy.DNDMode'):
                notifications[other] = {'Notification': other}
            events = {**transport, bt: dict(car, Other={}), notify: notifications,
                      'com.apple.iokit.matching': {'com.apple.accessoryd.matching.usbHost': {
                          'IOProviderClass': 'IOUSBHostInterface', 'IOMatchLaunchStream': True,
                          'IOPropertyMatch': {'SupportsIAP': True}}},
                      'com.apple.accessoryd.nf-events': {'com.apple.accessoryd.nf-events': {}}}
            for name in [*expected, 'dockaccessoryd']:
                label = 'com.apple.' + name
                job = dict(Label=label, Program='/usr/libexec/worker', MachServices={label: True},
                           LaunchEvents=events, RunAtLoad=True, KeepAlive=True)
                (daemons / (label + '.plist')).write_bytes(plistlib.dumps(job))
            subprocess.run([sys.executable, str(Path(__file__).with_name('mkjobs.py')), '--rest',
                            str(root), str(out)], check=True, env=dict(os.environ, ALLOW=''),
                           stdout=subprocess.DEVNULL)
            self.assertFalse((out / 'com.apple.dockaccessoryd.plist').exists())
            for name, triggers in expected.items():
                job = plistlib.loads((out / f'com.apple.{name}.plist').read_bytes())
                self.assertEqual(job.get('LaunchEvents', {}), triggers)
                self.assertNotIn('RunAtLoad', job)
                self.assertNotIn('KeepAlive', job)

    def test_carkit_capability_notification_requires_a_native_declaration(self):
        script = Path(__file__).with_name('mkjobs.py')
        label = 'com.apple.carkitd'
        changed = 'com.apple.carkit.capabilities-changed'
        topic = 'com.apple.notifyd.matching'
        native = {changed: {'Notification': changed}}
        disabled = {changed: {'#IfFeatureFlagEnabled': 'CarKit/unused', '#Then': native[changed]}}
        for case, notifications, expected in [('only', native, {topic: native}), ('absent', {}, {}),
                                              ('disabled', disabled, {}),
                                              ('different', {changed: {'Notification': 'other'}}, {})]:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                daemons = root / 'System/Library/LaunchDaemons'
                daemons.mkdir(parents=True)
                (root / 'worker').touch()
                job = dict(Label=label, Program='/worker', MachServices={label: True},
                           LaunchEvents={topic: notifications})
                name = label + '.plist'
                (daemons / name).write_bytes(plistlib.dumps(job))
                subprocess.run([sys.executable, str(script), '--rest', str(root), str(root / 'jobs')],
                               check=True, stdout=subprocess.DEVNULL)
                got = plistlib.loads((root / 'jobs' / name).read_bytes())
                self.assertEqual(got.get('LaunchEvents', {}), expected)

    def test_local_device_name_and_wifi_jobs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            daemons = root / 'System/Library/LaunchDaemons'
            daemons.mkdir(parents=True)
            out = root / 'jobs'
            lockdown = 'com.apple.mobile.lockdown'
            wifi = 'com.apple.wifip2pd'
            unix = dict(SockFamily='Unix', SockPathName='/var/run/lockdown.sock')
            sockets = dict(MyUnixSocket=unix, MyIPv4Socket=dict(SockFamily='IPv4', SockServiceName='62078'),
                           MyIPv6Socket=dict(SockFamily='IPv6', SockServiceName='62078'))
            jobs = {
                lockdown: dict(ProgramArguments=['/usr/libexec/lockdownd'], Sockets=sockets, RunAtLoad=True,
                               LaunchEvents={'com.apple.iokit.matching': {}}, RemoteServices={'remote': {}}),
                wifi: dict(Program='/usr/libexec/wifip2pd', MachServices={wifi: True}),
            }
            for label, job in jobs.items():
                (daemons / (label + '.plist')).write_bytes(plistlib.dumps(dict(job, Label=label)))
            command = [sys.executable, str(Path(__file__).with_name('mkjobs.py')), str(root), str(out), *jobs]
            subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
            local = plistlib.loads((out / (lockdown + '.plist')).read_bytes())
            self.assertFalse({'LaunchEvents', 'RemoteServices', 'RunAtLoad'} & local.keys())
            self.assertEqual(local['Sockets']['MyUnixSocket'], unix)
            for family, address in [('IPv4', '127.0.0.1'), ('IPv6', '::1')]:
                self.assertEqual(local['Sockets']['My' + family + 'Socket'],
                                 dict(SockFamily=family, SockServiceName='62078', SockNodeName=address))
            peer = plistlib.loads((out / (wifi + '.plist')).read_bytes())
            self.assertEqual(peer['MachServices'], {wifi: True})
            self.assertNotIn('RunAtLoad', peer)
            del sockets['MyIPv6Socket']
            (daemons / (lockdown + '.plist')).write_bytes(plistlib.dumps(dict(jobs[lockdown], Label=lockdown)))
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('unexpected lockdownd socket layout', result.stderr)

    def test_usb_device_event_is_explicit_local_and_exact(self):
        lockdown = 'com.apple.mobile.lockdown'
        config = 'com.apple.configd'
        topic = 'com.apple.iokit.matching'
        usb = 'com.apple.lockdown.USBHost'
        service = 'com.apple.SystemConfiguration.USBDeviceConfig'
        match = dict(IOMatchAll=True, IOMatchLaunchStream=True, IOProviderClass='IOResources',
                     IOPropertyMatch=dict(AppleUSBCableType='USBHost'))
        sockets = dict(MyUnixSocket=dict(SockFamily='Unix', SockPathName='/var/run/lockdown.sock'),
                       MyIPv4Socket=dict(SockFamily='IPv4', SockServiceName='62078'),
                       MyIPv6Socket=dict(SockFamily='IPv6', SockServiceName='62078'))
        job = dict(Label=lockdown, ProgramArguments=['/usr/libexec/lockdownd'], Sockets=sockets,
                   RemoteServices={'unused': True}, RunAtLoad=True,
                   LaunchEvents={topic: {usb: match, 'other': {}}, 'com.apple.notifyd.matching': {'other': {}}})
        configd = dict(Label=config, ProgramArguments=['/usr/libexec/configd'], KeepAlive=True,
                       MachServices={service: True, 'unrelated': True})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            daemons = root / 'System/Library/LaunchDaemons'
            daemons.mkdir(parents=True)
            out = root / 'jobs'
            binary = root / 'usr/libexec/configd'
            binary.parent.mkdir(parents=True)
            binary.touch()
            command = [sys.executable, str(Path(__file__).with_name('mkjobs.py')), '--rest',
                       str(root), str(out), lockdown]

            def run(enabled):
                for entry in (job, configd):
                    (daemons / (entry['Label'] + '.plist')).write_bytes(plistlib.dumps(entry))
                return subprocess.run(command, env=dict(os.environ, USB_DEVICE_EVENTS=enabled),
                                      capture_output=True, text=True)

            for value in ('0', '1'):
                result = run(value)
                self.assertEqual(result.returncode, 0, result.stderr)
                local = plistlib.loads((out / (lockdown + '.plist')).read_bytes())
                cfg = plistlib.loads((out / (config + '.plist')).read_bytes())
                self.assertEqual(local.get('LaunchEvents'), {topic: {usb: match}} if value == '1' else None)
                self.assertFalse({'RemoteServices', 'RunAtLoad', 'KeepAlive'} & local.keys())
                self.assertEqual(local['Sockets']['MyUnixSocket'], sockets['MyUnixSocket'])
                self.assertEqual(local['Sockets']['MyIPv4Socket']['SockNodeName'], '127.0.0.1')
                self.assertEqual(local['Sockets']['MyIPv6Socket']['SockNodeName'], '::1')
                self.assertEqual(cfg['MachServices'], configd['MachServices'])
                self.assertIs(cfg.get('KeepAlive'), True if value == '1' else None)
            for key in tuple(match):
                saved = match.pop(key)
                self.assertIn('unexpected USBHost', run('1').stderr)
                match[key] = saved
            configd['KeepAlive'] = False
            self.assertIn('unexpected configd USB', run('1').stderr)
            configd['KeepAlive'] = True
            del configd['MachServices'][service]
            self.assertIn('unexpected configd USB', run('1').stderr)

    def test_on_demand_jobs_with_environment_setting(self):
        script = Path(__file__).with_name('mkjobs.py')
        for packed in (None, '1'):
            with self.subTest(packed=packed), tempfile.TemporaryDirectory() as directory:
                root = Path(directory) / 'ios'
                jobs = [('LaunchDaemons', 'com.example.base'),
                        ('LaunchDaemons', 'com.example.worker'),
                        ('LaunchAngels', 'com.example.poster')]
                for kind, label in jobs:
                    folder = root / 'System/Library' / kind
                    folder.mkdir(parents=True, exist_ok=True)
                    program = '/usr/libexec/' + label
                    binary = root / program.lstrip('/')
                    binary.parent.mkdir(parents=True, exist_ok=True)
                    binary.touch()
                    data = dict(Label=label, Program=program, RunAtLoad=True,
                                KeepAlive=True, MachServices={label: True})
                    (folder / (label + '.plist')).write_bytes(plistlib.dumps(data))
                dest = Path(directory) / 'output'
                env = dict(os.environ)
                env.pop('RWA_PACKED16', None)
                if packed is not None:
                    env['RWA_PACKED16'] = packed
                subprocess.run([sys.executable, str(script), '--rest', str(root),
                                str(dest), jobs[0][1]], env=env, check=True,
                               stdout=subprocess.DEVNULL)
                self.assertEqual({p.name for p in dest.iterdir()},
                                 {label + '.plist' for _, label in jobs})
                for index, (_, label) in enumerate(jobs):
                    data = plistlib.loads((dest / (label + '.plist')).read_bytes())
                    self.assertEqual(data['Label'], label)
                    self.assertEqual(data['MachServices'], {label: True})
                    self.assertEqual(data.get('EnvironmentVariables', {}).get('RWA_PACKED16'), packed)
                    if index:
                        self.assertNotIn('RunAtLoad', data)
                        self.assertNotIn('KeepAlive', data)

    def test_cache_keeps_the_stock_sharing_angel(self):
        # build.sh can stage angels before package.py gets a chance to add them.
        # The directory holding a staged copy is not the launchd job class.
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            folder = base / 'LaunchDaemons'
            folder.mkdir()
            angel = '/System/Library/LaunchAngels/'
            daemon = '/System/Library/LaunchDaemons/'
            sharing = 'com.apple.sharinguiservice'
            service = 'com.apple.sharinguiservice.services'
            src = {'Label': sharing, 'MachServices': {service: True}}
            stock = {angel + sharing + '.plist': src,
                     daemon + 'ordinary.plist': {'Label': 'com.example.worker'},
                     angel + 'unused.plist': {'Label': 'com.example.unused'},
                     angel + 'other.plist': {'Label': 'com.example.other'},
                     angel + 'custom.plist': {'Label': 'com.example.customized',
                                              'MachServices': {'service': {'_ExperimentalNonLaunching': True}}}}
            apple = base / 'apple.plist'
            out = base / 'launchd.plist'
            metadata = {'VersionNumber': 1, 'Symlinks': {'a': 'b'}, 'AppExtensions': {}}
            script = Path(__file__).with_name('mkcache.py')

            def build():
                apple.write_bytes(plistlib.dumps(dict(metadata, LaunchDaemons=stock)))
                subprocess.run([sys.executable, str(script), str(apple), str(folder), str(out)],
                               check=True, stdout=subprocess.DEVNULL)
                cache = plistlib.loads(out.read_bytes())
                jobs = cache.pop('LaunchDaemons')
                self.assertEqual(cache, metadata)
                return jobs

            staged = dict(src, StandardOutPath='/dev/console')
            present = {sharing: staged, 'ordinary': {'Label': 'com.example.worker'},
                       'other': {'Label': 'com.example.custom'}, 'extra': {'Label': 'com.example.extra'},
                       'custom': {'Label': 'com.example.customized', 'MachServices': {'service': True}}}
            for name, job in present.items():
                (folder / (name + '.plist')).write_bytes(plistlib.dumps(job))
            jobs = build()
            expected = {(angel if name == sharing else daemon) + name + '.plist': job
                        for name, job in present.items()}
            self.assertEqual(jobs, expected)
            # When both sources provide the same file, mkjobs chooses the daemon.
            stock[daemon + sharing + '.plist'] = src
            expected[daemon + sharing + '.plist'] = expected.pop(angel + sharing + '.plist')
            self.assertEqual(build(), expected)

    def test_rest_retains_photo_fastpass_dependencies(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'ios'
            daemons = root / 'System/Library/LaunchDaemons'
            daemons.mkdir(parents=True)
            binary = root / 'usr/libexec/worker'
            binary.parent.mkdir(parents=True)
            binary.touch()
            dest = Path(directory) / 'jobs'
            media = 'com.apple.mediaanalysisd'
            cloud = 'com.apple.cloudphotod'
            assets = 'com.apple.assetsd'
            initial = cloud + '.initialdownload.fastpass'
            maintenance = media + '.photos.maintenance.fastpass'
            scene = media + '.photos.scene.fastpass'
            face = media + '.photos.face.fastpass'
            search = assets + '.PhotosSearchIndexing.fastpass'
            task = {'NonRepeatingTask': {'FastPassTask': {'ProcessingTaskIdentifiers': ['analysis']}},
                    'RequiresBuddyComplete': True}

            def dependent(identifier):
                return dict(task, Dependencies=[{'DependencyIdentifier': identifier,
                                                 'DependencyType': 'DependencyTypeCompletion'}])

            declarations = {
                cloud: {initial: dict(task, RequiresNetworkConnectivity=True)},
                media: {maintenance: dependent(initial), scene: dependent(maintenance),
                        face: dependent(maintenance)},
                assets: {search: dict(dependent(initial), FeatureCodes=[105])},
                'com.example.other': {initial: task},
            }
            activity = {'com.example.activity': {'Interval': 3600}}
            for label, fastpass in declarations.items():
                events = {'com.apple.xpc.activity': activity,
                          'com.apple.bg.system.task': dict(fastpass, periodic={'Priority': 'Utility'})}
                job = dict(Label=label, Program='/usr/libexec/worker', MachServices={label: True},
                           RunAtLoad=True, LaunchEvents=events)
                (daemons / (label + '.plist')).write_bytes(plistlib.dumps(job))
            subprocess.run([sys.executable, str(Path(__file__).with_name('mkjobs.py')), '--rest',
                            str(root), str(dest)], check=True, stdout=subprocess.DEVNULL)
            for label, fastpass in declarations.items():
                job = plistlib.loads((dest / (label + '.plist')).read_bytes())
                expected = {'com.apple.xpc.activity': activity}
                if label in (media, cloud, assets):
                    expected['com.apple.bg.system.task'] = fastpass
                self.assertEqual(job['LaunchEvents'], expected)
                self.assertNotIn('RunAtLoad', job)

    def test_rest_allows_mobileassetd_and_unblocks_spaceattributiond_narrowly(self):
        script = Path(__file__).with_name('mkjobs.py')
        mobileassetd = 'com.apple.mobileassetd'
        spaceattributiond = 'com.apple.spaceattributiond'
        unaffected = 'com.example.other'
        denied = 'com.apple.audio'

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'ios'
            daemons = root / 'System/Library/LaunchDaemons'
            daemons.mkdir(parents=True)
            output = Path(directory) / 'jobs'
            labels = (mobileassetd, spaceattributiond, unaffected, denied)
            for index, label in enumerate(labels):
                program = f'/usr/libexec/worker-{index}'
                binary = root / program.lstrip('/')
                binary.parent.mkdir(parents=True, exist_ok=True)
                binary.touch()
                job = {
                    'Label': label,
                    'Program': program,
                    'MachServices': {label: True},
                    '_LimitLoadToDeviceTree': {'filesystems': 'e-apfs'},
                    'RunAtLoad': True,
                    'KeepAlive': True,
                }
                (daemons / f'{label}.plist').write_bytes(plistlib.dumps(job))

            env = dict(os.environ)
            env.pop('ALLOW', None)
            subprocess.run([sys.executable, str(script), '--rest', str(root), str(output)],
                           env=env, check=True, stdout=subprocess.DEVNULL)

            generated = {path.stem: plistlib.loads(path.read_bytes()) for path in output.iterdir()}
            self.assertEqual(set(generated), {mobileassetd, spaceattributiond, unaffected})
            self.assertNotIn('_LimitLoadToDeviceTree', generated[spaceattributiond])
            for label in (mobileassetd, unaffected):
                self.assertEqual(generated[label]['_LimitLoadToDeviceTree'],
                                 {'filesystems': 'e-apfs'})
            for job in generated.values():
                self.assertNotIn('RunAtLoad', job)
                self.assertNotIn('KeepAlive', job)

    def test_screen_time_events_are_opt_in_and_job_specific(self):
        script = Path(__file__).with_name('mkjobs.py')
        tasks = 'com.apple.bg.system.task'
        changes = 'com.apple.ManagedSettings.effective-settings.changed'
        screen = 'com.apple.ScreenTimeAgent'
        managed = 'com.apple.ManagedSettingsAgent'
        usage = 'com.apple.UsageTrackingAgent'
        dmd = 'com.apple.dmd'
        shadow = 'com.apple.screentime.task.shadow-migration'
        migration = managed + '.PostInstall-Migration'
        system_migration = managed + '.system.PostInstall-Migration'
        activity_change = usage + '.effective-settings.changed'
        policy_change = dmd + '.effective-settings'
        install = dict(PostInstall=True, RequiresBuddyComplete=True)
        native = {
            screen: {tasks: {shadow: dict(install, Priority='Maintenance',
                                          RequiresNetworkConnectivity=True, RequiresProtectionClass='C')}},
            managed: {tasks: {name: dict(install, NonRepeatingTask={'ScheduleAfter': 5,
                                                                    'TrySchedulingBefore': 60})
                              for name in (migration, system_migration)}},
            usage: {changes: {activity_change: {'SettingsGroups': ['deviceActivity']}}},
            dmd: {changes: {policy_change: {'SettingsGroups': ['account', 'screenTime', 'shield']}}},
            'com.apple.FamilyControlsAgent': {},
            'com.apple.ScreenTimeSettingsAgent': {},
            'com.example.other': {},
        }
        notify = 'com.apple.notifyd.matching'
        app = usage + '.registration.application'
        native[usage][notify] = {name: {'Notification': name}
                                 for name in (app, 'SignificantTimeChangeNotification',
                                              usage + '.registration.now-playing',
                                              usage + '.registration.video', usage + '.registration.web-domain')}
        # The stock agent sees the first unlock, while dmd additionally
        # listens for installed applications and policy budget changes.
        first_unlock = 'com.apple.mobile.keybagd.first_unlock'
        distributed = 'com.apple.distnoted.matching'
        registered = 'com.apple.LaunchServices.applicationRegistered'
        category = 'com.apple.framework.ctcategories.categoriesdidchange'
        idle = usage + '.distributed-notification.duet-sync-coordinator-did-idle'
        native[screen][notify] = {first_unlock: {'Notification': first_unlock}}
        native[dmd][notify] = {n: {'Notification': n} for n in
                               (first_unlock, 'SignificantTimeChangeNotification', dmd + '.budget.didChange')}
        native[dmd][distributed] = {n: {'Name': n} for n in (registered, category)}
        native[usage][distributed] = {idle: {'Name': '_DKSync2CoordinatorDidIdleNotification'}}
        # Give every job all the entries. Neither a familiar topic nor the right event
        # name on the wrong job should opt in other tasks, listeners or wake-ups.
        common = {'com.apple.xpc.activity': {'com.example.activity': {'Interval': 3600}}}
        events = dict(common)
        events[tasks] = {**native[screen][tasks], **native[managed][tasks], 'unrelated': install}
        events[changes] = {**native[usage][changes], **native[dmd][changes],
                           'unrelated': {'SettingsGroups': ['screenTime']}}
        events[notify] = {**native[usage][notify], **native[dmd][notify],
                          'unrelated': {'Notification': 'unrelated'}}
        events[distributed] = {**native[dmd][distributed], **native[usage][distributed],
                               'unrelated': {'Name': 'unrelated'}}

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'ios'
            daemons = root / 'System/Library/LaunchDaemons'
            daemons.mkdir(parents=True)
            binary = root / 'usr/libexec/worker'
            binary.parent.mkdir(parents=True)
            binary.touch()

            def generate(tag, flag, allow=dmd):
                for label in native:
                    job = dict(Label=label, Program='/usr/libexec/worker', MachServices={label: True},
                               RunAtLoad=True, KeepAlive=True, LaunchEvents=events)
                    (daemons / (label + '.plist')).write_bytes(plistlib.dumps(job))
                env = dict(os.environ, ALLOW=allow)
                env.pop('SCREEN_TIME_EVENTS', None)
                if flag is not None:
                    env['SCREEN_TIME_EVENTS'] = flag
                dest = Path(directory) / tag
                subprocess.run([sys.executable, str(script), '--rest', str(root), str(dest)],
                               env=env, check=True, stdout=subprocess.DEVNULL)
                return {p.stem: plistlib.loads(p.read_bytes()) for p in dest.iterdir()}

            for flag in (None, '0', '1'):
                generated = generate('jobs-' + str(flag), flag)
                self.assertEqual(set(generated), set(native))
                for label, extra in native.items():
                    with self.subTest(flag=flag, label=label):
                        job = generated[label]
                        self.assertEqual(job['LaunchEvents'], {**common, **extra} if flag == '1' else common)
                        self.assertEqual(job['MachServices'], {label: True})
                        self.assertNotIn('RunAtLoad', job)
                        self.assertNotIn('KeepAlive', job)
            # A future OS may reuse a name for a broader task. Do not schedule it.
            events[tasks][shadow] = {'PostInstall': True}
            events[tasks][migration] = {'RequiresBuddyComplete': True}
            events[tasks][system_migration] = dict(install, PostInstall=False)
            events[changes][activity_change] = {'SettingsGroups': ['unrelated']}
            events[changes][policy_change] = {'SettingsGroups': ['account']}
            events[notify] = {app: {'Notification': 'unrelated'}, 'unrelated': {'Notification': app},
                              first_unlock: {'Notification': first_unlock, 'Unexpected': True}}
            events[distributed] = {registered: {'Name': 'unrelated'}, category: {},
                                   idle: {'Name': '_DKSync2CoordinatorDidIdleNotification', 'Object': '*'}}
            for job in generate('changed', '1').values():
                self.assertEqual(job['LaunchEvents'], common)
            # A subscription alone must not create a missing migration.
            events[notify] = {first_unlock: {'Notification': first_unlock}}
            events[distributed] = {registered: {'Name': registered}}
            minimal = generate('minimal', '1')
            self.assertEqual(minimal[screen]['LaunchEvents'], {**common, notify: events[notify]})
            self.assertEqual(minimal[dmd]['LaunchEvents'],
                             {**common, notify: events[notify], distributed: events[distributed]})
            self.assertEqual(minimal[usage]['LaunchEvents'], common)
            # Independent notifications must not rely on a migration dictionary.
            events.pop(tasks)
            no_tasks = generate('no-tasks', '1')
            self.assertEqual(no_tasks[screen]['LaunchEvents'], minimal[screen]['LaunchEvents'])
            self.assertEqual(no_tasks[managed]['LaunchEvents'], common)
            events[notify] = [first_unlock]
            events[distributed] = registered
            for job in generate('wrong-types', '1').values():
                self.assertEqual(job['LaunchEvents'], common)
            self.assertNotIn(dmd, generate('denied', '1', allow=''))

    def test_feature_flag_conditionals(self):
        script = Path(__file__).with_name('mkjobs.py')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'ios'
            ff_dir = root / 'System/Library/FeatureFlags/Domain'
            ff_dir.mkdir(parents=True, exist_ok=True)
            (ff_dir / 'AirPlay.plist').write_bytes(plistlib.dumps({
                'airplayd': {'DevelopmentPhase': 'FeatureComplete'},
                'ugl': {'DevelopmentPhase': 'FeatureComplete'},
            }))
            (ff_dir / 'CameraCapture.plist').write_bytes(plistlib.dumps({
                'cameracaptured': {'DevelopmentPhase': 'FeatureComplete'},
            }))
            (ff_dir / 'TextComposer.plist').write_bytes(plistlib.dumps({
                'TextComposerDaemon': {'Enabled': True},
            }))

            daemons = root / 'System/Library/LaunchDaemons'
            daemons.mkdir(parents=True, exist_ok=True)
            for name in ('base', 'airplayd', 'mxd', 'cameracaptured', 'genexp', 'disabled_job'):
                prog = root / 'usr/libexec' / name
                prog.parent.mkdir(parents=True, exist_ok=True)
                prog.touch()

            (daemons / 'com.example.base.plist').write_bytes(plistlib.dumps({
                'Label': 'com.example.base',
                'Program': '/usr/libexec/base',
                'MachServices': {
                    'com.example.base': True,
                    'com.example.legacy': {'#IfFeatureFlagDisabled': 'AirPlay/airplayd', '#Then': True},
                },
            }))
            (daemons / 'com.apple.airplayd.plist').write_bytes(plistlib.dumps({
                'Label': 'com.apple.airplayd',
                'Program': '/usr/libexec/airplayd',
                'MachServices': {
                    'com.apple.coremedia.endpointmanager.xpc': {
                        '#IfFeatureFlagEnabled': 'AirPlay/airplayd', '#Then': True,
                    },
                    'com.apple.airplay.receiver.mediaremote.services': {
                        '#IfFeatureFlagEnabled': 'AirPlay/airplayd',
                        '#Then': {'#IfFeatureFlagEnabled': 'AirPlay/ugl', '#Then': True},
                    },
                },
            }))
            (daemons / 'com.example.mxd.plist').write_bytes(plistlib.dumps({
                'Label': 'com.example.mxd',
                'Program': '/usr/libexec/mxd',
                'MachServices': {
                    'com.example.mxd.core': True,
                    'com.apple.coremedia.endpointmanager.xpc': {
                        '#IfFeatureFlagDisabled': 'AirPlay/airplayd', '#Then': True,
                    },
                },
            }))
            (daemons / 'com.apple.cameracaptured.plist').write_bytes(plistlib.dumps({
                'Label': 'com.apple.cameracaptured',
                'Program': '/usr/libexec/cameracaptured',
                'MachServices': {
                    '#IfFeatureFlagEnabled': 'CameraCapture/cameracaptured',
                    '#Then': {'com.apple.coremedia.capturesource': True},
                },
            }))
            (daemons / 'com.example.genexp.plist').write_bytes(plistlib.dumps({
                'Label': 'com.example.genexp',
                'Program': '/usr/libexec/genexp',
                'MachServices': {
                    'com.example.genexp.session': True,
                    'com.example.textcomp': {
                        '#IfFeatureFlagDisabled': 'TextComposer/TextComposerDaemon',
                        '#Then': True,
                        '#Else': False,
                    },
                },
            }))
            (daemons / 'com.example.disabled.plist').write_bytes(plistlib.dumps({
                'Label': 'com.example.disabled',
                'Program': '/usr/libexec/disabled_job',
                'Disabled': {'#IfFeatureFlagDisabled': 'Missing/Flag', '#Then': True},
                'MachServices': {'com.example.disabled': True},
            }))

            dest = Path(directory) / 'output'
            subprocess.run([sys.executable, str(script), '--rest', str(root),
                            str(dest), 'com.example.base'], check=True, stdout=subprocess.DEVNULL)

            self.assertNotIn('com.example.disabled.plist', {p.name for p in dest.iterdir()})
            base = plistlib.loads((dest / 'com.example.base.plist').read_bytes())
            self.assertEqual(base['MachServices'], {'com.example.base': True})

            airplay = plistlib.loads((dest / 'com.apple.airplayd.plist').read_bytes())
            self.assertEqual(airplay['MachServices'], {
                'com.apple.coremedia.endpointmanager.xpc': True,
                'com.apple.airplay.receiver.mediaremote.services': True,
            })

            mxd = plistlib.loads((dest / 'com.example.mxd.plist').read_bytes())
            self.assertEqual(mxd['MachServices'], {'com.example.mxd.core': True})

            cam = plistlib.loads((dest / 'com.apple.cameracaptured.plist').read_bytes())
            self.assertEqual(cam['MachServices'], {'com.apple.coremedia.capturesource': True})

            genexp = plistlib.loads((dest / 'com.example.genexp.plist').read_bytes())
            self.assertEqual(genexp['MachServices'], {'com.example.genexp.session': True})

    def test_both_commcenter_plists_ship_with_device_tree_conditions(self):
        """launchd picks one of CommCenter's two plists by the device tree's baseband node; both are shipped."""
        script = Path(__file__).with_name('mkjobs.py')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'ios'
            daemons = root / 'System/Library/LaunchDaemons'
            daemons.mkdir(parents=True)
            program = '/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter'
            for path in (program, '/usr/libexec/base'):
                (root / path.lstrip('/')).parent.mkdir(parents=True, exist_ok=True)
                (root / path.lstrip('/')).touch()
            (daemons / 'com.example.base.plist').write_bytes(plistlib.dumps(dict(
                Label='com.example.base', Program='/usr/libexec/base', MachServices={'com.example.base': True})))
            common = {'com.apple.commcenter.xpc': True, 'com.apple.commcenter.coretelephony.xpc': True}
            variants = {
                'com.apple.CommCenter': ('_LimitLoadToDeviceTree',
                                         dict(common, **{'com.apple.CellularPlanDaemon.xpc': True})),
                'com.apple.CommCenter-noncellular': ('_LimitLoadFromDeviceTree', common),
            }
            for name, (key, services) in variants.items():
                (daemons / (name + '.plist')).write_bytes(plistlib.dumps({
                    'Label': 'com.apple.CommCenter', 'ProgramArguments': [program], 'UserName': '_wireless',
                    'KeepAlive': True, 'MachServices': services, key: 'baseband'}))
            dest = Path(directory) / 'output'
            env = dict(os.environ, OSLOG='com.apple.CommCenter')
            subprocess.run([sys.executable, str(script), '--rest', str(root), str(dest), 'com.example.base'],
                           env=env, check=True, stdout=subprocess.DEVNULL)
            for name, (key, services) in variants.items():
                data = plistlib.loads((dest / (name + '.plist')).read_bytes())
                other = ({'_LimitLoadToDeviceTree', '_LimitLoadFromDeviceTree'} - {key}).pop()
                self.assertEqual(data['Label'], 'com.apple.CommCenter')
                self.assertEqual(data[key], 'baseband')
                self.assertNotIn(other, data)
                self.assertEqual(data['MachServices'], services)
                self.assertNotIn('KeepAlive', data)
                # OSLOG names a plist by its file name, so each variant is selected on its own
                self.assertEqual(data.get('EnvironmentVariables', {}).get('OS_ACTIVITY_DT_MODE'),
                                 'YES' if name == 'com.apple.CommCenter' else None)

    def test_imagent_retains_run_at_load_for_sms_notifications(self):
        """com.apple.imagent keeps RunAtLoad and crash-restart KeepAlive under --rest."""
        script = Path(__file__).with_name('mkjobs.py')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'ios'
            daemons = root / 'System/Library/LaunchDaemons'
            daemons.mkdir(parents=True)
            imagent_prog = '/System/Library/PrivateFrameworks/IMCore.framework/imagent.app/imagent'
            other_prog = '/usr/libexec/otherd'
            for path in (imagent_prog, other_prog):
                (root / path.lstrip('/')).parent.mkdir(parents=True, exist_ok=True)
                (root / path.lstrip('/')).touch()
            (daemons / 'com.apple.imagent.plist').write_bytes(plistlib.dumps({
                'Label': 'com.apple.imagent',
                'ProgramArguments': [imagent_prog],
                'RunAtLoad': True,
                'KeepAlive': {'SuccessfulExit': False},
                'MachServices': {
                    'com.apple.imagent.embedded.auth': True,
                    'com.apple.usernotifications.delegate.com.apple.MobileSMS': True,
                },
            }))
            (daemons / 'com.example.otherd.plist').write_bytes(plistlib.dumps({
                'Label': 'com.example.otherd',
                'Program': other_prog,
                'RunAtLoad': True,
                'KeepAlive': {'SuccessfulExit': False},
                'MachServices': {'com.example.otherd': True},
            }))
            dest = Path(directory) / 'output'
            subprocess.run([sys.executable, str(script), '--rest', str(root), str(dest)],
                           check=True, stdout=subprocess.DEVNULL)
            imagent = plistlib.loads((dest / 'com.apple.imagent.plist').read_bytes())
            self.assertIs(imagent.get('RunAtLoad'), True)
            self.assertEqual(imagent.get('KeepAlive'), {'SuccessfulExit': False})
            self.assertIn('com.apple.usernotifications.delegate.com.apple.MobileSMS', imagent['MachServices'])
            other = plistlib.loads((dest / 'com.example.otherd.plist').read_bytes())
            self.assertNotIn('RunAtLoad', other)
            self.assertNotIn('KeepAlive', other)

    def test_thermalmonitord_default_blocked_and_optin_explicit_preserves_triggers(self):
        """com.apple.thermalmonitord stays denied under --rest alone, and keeps stock triggers when explicitly named."""
        script = Path(__file__).with_name('mkjobs.py')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'ios'
            daemons = root / 'System/Library/LaunchDaemons'
            daemons.mkdir(parents=True)
            prog = root / 'usr/libexec/thermalmonitord'
            prog.parent.mkdir(parents=True, exist_ok=True)
            prog.touch()
            (daemons / 'com.apple.thermalmonitord.plist').write_bytes(plistlib.dumps({
                'Label': 'com.apple.thermalmonitord',
                'ProgramArguments': ['/usr/libexec/thermalmonitord'],
                'KeepAlive': {'SuccessfulExit': False},
                'LaunchEvents': {
                    'com.apple.notifyd.matching': {
                        'com.apple.ManagedConfiguration.profileListChanged': {
                            'Notification': 'com.apple.ManagedConfiguration.profileListChanged',
                        },
                    },
                },
                'MachServices': {
                    'com.apple.thermalMonitor.siriEnabledNote': True,
                    'com.apple.thermalmonitord.watchdog': True,
                },
            }))
            dest_default = Path(directory) / 'default'
            subprocess.run([sys.executable, str(script), '--rest', str(root), str(dest_default)],
                           check=True, stdout=subprocess.DEVNULL)
            self.assertFalse((dest_default / 'com.apple.thermalmonitord.plist').exists())

            dest_optin = Path(directory) / 'optin'
            subprocess.run([sys.executable, str(script), '--rest', str(root), str(dest_optin),
                            'com.apple.thermalmonitord'],
                           check=True, stdout=subprocess.DEVNULL)
            tm = plistlib.loads((dest_optin / 'com.apple.thermalmonitord.plist').read_bytes())
            self.assertEqual(tm.get('KeepAlive'), {'SuccessfulExit': False})
            self.assertIn('com.apple.notifyd.matching', tm.get('LaunchEvents', {}))
            self.assertEqual(set(tm.get('MachServices', {})), {
                'com.apple.thermalMonitor.siriEnabledNote',
                'com.apple.thermalmonitord.watchdog',
            })
            self.assertEqual(tm.get('StandardErrorPath'), '/dev/console')
            self.assertEqual(tm.get('StandardOutPath'), '/dev/console')

    def test_seld_denied_while_reset_and_passd_kept(self):
        """com.apple.seld stays denied (avoiding Mode 3 QueuedXPC hang) while reset/passd stay active."""
        script = Path(__file__).with_name('mkjobs.py')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'ios'
            daemons = root / 'System/Library/LaunchDaemons'
            daemons.mkdir(parents=True)
            specs = [
                ('com.apple.seld', '/usr/libexec/seld',
                 {'com.apple.seld.aps': True, 'com.apple.seld.tsmmanager': True}),
                ('com.apple.devicedataresetd', '/usr/libexec/devicedataresetd',
                 {'com.apple.devicedatareset.DeviceDataResetService': True}),
                ('com.apple.passd', '/System/Library/PrivateFrameworks/PassKitCore.framework/passd',
                 {'com.apple.passd.library': True}),
            ]
            for label, prog, services in specs:
                binary = root / prog.lstrip('/')
                binary.parent.mkdir(parents=True, exist_ok=True)
                binary.touch()
                (daemons / f'{label}.plist').write_bytes(plistlib.dumps({
                    'Label': label,
                    'Program': prog,
                    'MachServices': services,
                    'RunAtLoad': True,
                }))

            for tag, allow in (('empty', ''), ('k90_default', 'com.apple.dmd audio bluetooth')):
                dest = Path(directory) / f'out_{tag}'
                subprocess.run([sys.executable, str(script), '--rest', str(root), str(dest)],
                               check=True, env=dict(os.environ, ALLOW=allow),
                               stdout=subprocess.DEVNULL)
                self.assertFalse((dest / 'com.apple.seld.plist').exists(), tag)
                reset_job = plistlib.loads((dest / 'com.apple.devicedataresetd.plist').read_bytes())
                self.assertEqual(reset_job['MachServices'],
                                 {'com.apple.devicedatareset.DeviceDataResetService': True})
                passd_job = plistlib.loads((dest / 'com.apple.passd.plist').read_bytes())
                self.assertEqual(passd_job['MachServices'], {'com.apple.passd.library': True})

            dest_allow = Path(directory) / 'out_allow_seld'
            subprocess.run([sys.executable, str(script), '--rest', str(root), str(dest_allow)],
                           check=True, env=dict(os.environ, ALLOW='com.apple.seld'),
                           stdout=subprocess.DEVNULL)
            self.assertTrue((dest_allow / 'com.apple.seld.plist').exists())

    def test_seserviced_and_softposreaderd_denied_while_privacy_daemons_kept(self):
        """Stockholm eSE daemons (seserviced/softposreaderd) stay denied while Privacy services stay active."""
        script = Path(__file__).with_name('mkjobs.py')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'ios'
            daemons = root / 'System/Library/LaunchDaemons'
            daemons.mkdir(parents=True)
            blocked = [
                ('com.apple.seserviced', '/usr/libexec/seserviced',
                 {'com.apple.seserviced': True, 'com.apple.seserviced.session': True}),
                ('com.apple.softposreaderd', '/usr/libexec/softposreaderd',
                 {'com.apple.softposreaderd': True}),
            ]
            kept = [
                ('com.apple.tccd', '/System/Library/PrivateFrameworks/TCC.framework/Support/tccd',
                 {'com.apple.tccd.system': True}),
                ('com.apple.locationd', '/usr/libexec/locationd',
                 {'com.apple.locationd.desktop.registration': True}),
                ('com.apple.privacyaccountingd', '/usr/libexec/privacyaccountingd',
                 {'com.apple.privacyaccountingd': True}),
                ('com.apple.deviceaccessd', '/usr/libexec/deviceaccessd',
                 {'com.apple.DeviceAccess.xpc': True}),
                ('com.apple.locationaccessstored', '/usr/libexec/locationaccessstored',
                 {'com.apple.locationaccessstored.registration': True}),
                ('com.apple.appprotectiond', '/usr/libexec/appprotectiond',
                 {'com.apple.appprotectiond.guard': True}),
                ('com.apple.CoreAuthentication.daemon', '/usr/libexec/coreauthd',
                 {'com.apple.CoreAuthentication.daemon': True}),
            ]
            for label, prog, services in [*blocked, *kept]:
                binary = root / prog.lstrip('/')
                binary.parent.mkdir(parents=True, exist_ok=True)
                binary.touch()
                (daemons / f'{label}.plist').write_bytes(plistlib.dumps({
                    'Label': label, 'Program': prog, 'MachServices': services,
                }))

            for tag, allow in (('empty', ''), ('k90_default', 'com.apple.dmd audio bluetooth')):
                dest = Path(directory) / f'out_{tag}'
                subprocess.run([sys.executable, str(script), '--rest', str(root), str(dest)],
                               check=True, env=dict(os.environ, ALLOW=allow),
                               stdout=subprocess.DEVNULL)
                for label, _, _ in blocked:
                    self.assertFalse((dest / f'{label}.plist').exists(), f'{tag}: {label}')
                for label, _, services in kept:
                    job = plistlib.loads((dest / f'{label}.plist').read_bytes())
                    self.assertEqual(job['MachServices'], services, f'{tag}: {label}')

            dest_allow = Path(directory) / 'out_allow'
            subprocess.run([sys.executable, str(script), '--rest', str(root), str(dest_allow)],
                           check=True,
                           env=dict(os.environ, ALLOW='com.apple.seserviced com.apple.softposreaderd'),
                           stdout=subprocess.DEVNULL)
            for label, _, _ in blocked:
                self.assertTrue((dest_allow / f'{label}.plist').exists(), label)

    def test_ca_vibrant_clamp_limit_forwarding(self):
        """CA_VIBRANT_CLAMP_LIMIT is omitted by default and forwarded to explicit and --rest jobs when set."""
        script = Path(__file__).with_name('mkjobs.py')
        for val in (None, '1'):
            with self.subTest(val=val), tempfile.TemporaryDirectory() as directory:
                root = Path(directory) / 'ios'
                jobs = [('LaunchDaemons', 'com.apple.backboardd'),
                        ('LaunchDaemons', 'com.example.worker'),
                        ('LaunchAngels', 'com.example.angel')]
                for kind, label in jobs:
                    folder = root / 'System/Library' / kind
                    folder.mkdir(parents=True, exist_ok=True)
                    prog = '/usr/libexec/' + label
                    binary = root / prog.lstrip('/')
                    binary.parent.mkdir(parents=True, exist_ok=True)
                    binary.touch()
                    (folder / (label + '.plist')).write_bytes(plistlib.dumps({
                        'Label': label, 'Program': prog, 'MachServices': {label: True},
                    }))
                dest = Path(directory) / 'out'
                env = dict(os.environ)
                env.pop('CA_VIBRANT_CLAMP_LIMIT', None)
                if val is not None:
                    env['CA_VIBRANT_CLAMP_LIMIT'] = val
                subprocess.run([sys.executable, str(script), '--rest', str(root),
                                str(dest), 'com.apple.backboardd'],
                               env=env, check=True, stdout=subprocess.DEVNULL)
                for _, label in jobs:
                    data = plistlib.loads((dest / (label + '.plist')).read_bytes())
                    self.assertEqual(data.get('EnvironmentVariables', {}).get('CA_VIBRANT_CLAMP_LIMIT'), val)

    def test_lskdd_fairplay_and_fileindexerd_denied_while_live_daemons_kept(self):
        """No-SEP crash-loopers (lskdd/lskdP7d/fairplayd.*/fileindexerd) stay denied while live services remain."""
        script = Path(__file__).with_name('mkjobs.py')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'ios'
            daemons = root / 'System/Library/LaunchDaemons'
            daemons.mkdir(parents=True)
            ff_dir = root / 'System/Library/FeatureFlags/Domain'
            ff_dir.mkdir(parents=True)
            # Force FileIndexer/IndexerDaemon enabled to prove explicit DENY guards against future flag flips.
            (ff_dir / 'FileIndexer.plist').write_bytes(plistlib.dumps({
                'IndexerDaemon': {'Enabled': True},
            }))

            blocked_specs = [
                ('com.apple.lskdd', '/usr/libexec/lskdd', {'com.apple.lskdd': True},
                 {'_LimitLoadFromDeviceTree': 'device-supports-gf2', 'ThrottleInterval': 0}),
                ('com.apple.lskdP7d', '/usr/libexec/lskdP7d', {'com.apple.lskdd': True},
                 {'_LimitLoadToDeviceTree': 'device-supports-gf2', 'ThrottleInterval': 0}),
                ('com.apple.fairplayd.H2', '/usr/sbin/fairplayd.H2', {'com.apple.fairplayd.versioned': True}, {}),
                ('com.apple.fairplayd.A2', '/usr/sbin/fairplayd.A2', {'com.apple.fairplayd.versioned': True}, {}),
                ('com.apple.fairplayd.T2', '/usr/sbin/fairplayd.T2', {'com.apple.fairplayd.versioned': True}, {}),
                ('com.apple.fileindexerd', '/usr/libexec/fileindexerd', {'com.apple.FileIndexer': True},
                 {'Disabled': {'#Then': True, '#IfFeatureFlagDisabled': 'FileIndexer/IndexerDaemon'}}),
            ]
            kept_specs = [
                ('com.apple.fairplaydeviceidentityd', '/usr/libexec/fairplaydeviceidentityd',
                 {'com.apple.fairplaydeviceidentityd': True}),
                ('com.apple.accessibility.heard', '/usr/libexec/heard',
                 {'com.apple.accessibility.heard': True}),
                ('com.apple.cloudpaird', '/usr/libexec/audioaccessoryd',
                 {'com.apple.BTServer.cloudpairing': True, 'com.apple.AudioAccessoryServices': True}),
            ]
            for label, prog, services, extra in blocked_specs:
                binary = root / prog.lstrip('/')
                binary.parent.mkdir(parents=True, exist_ok=True)
                binary.touch()
                (daemons / f'{label}.plist').write_bytes(plistlib.dumps({
                    'Label': label, 'Program': prog, 'MachServices': services, **extra,
                }))
            for label, prog, services in kept_specs:
                binary = root / prog.lstrip('/')
                binary.parent.mkdir(parents=True, exist_ok=True)
                binary.touch()
                (daemons / f'{label}.plist').write_bytes(plistlib.dumps({
                    'Label': label, 'Program': prog, 'MachServices': services,
                }))

            for tag, allow in (('empty', ''), ('k90_default', 'com.apple.dmd audio bluetooth')):
                dest = Path(directory) / f'out_{tag}'
                subprocess.run([sys.executable, str(script), '--rest', str(root), str(dest)],
                               check=True, env=dict(os.environ, ALLOW=allow),
                               stdout=subprocess.DEVNULL)
                for label, _, _, _ in blocked_specs:
                    self.assertFalse((dest / f'{label}.plist').exists(), f'{tag}: {label}')
                for label, _, services in kept_specs:
                    job = plistlib.loads((dest / f'{label}.plist').read_bytes())
                    self.assertEqual(job['MachServices'], services, f'{tag}: {label}')

    def test_non_ios_variant_plists_filtered_in_rest_mode(self):
        """_LimitLoadToVariant IsDarwinOS/HasFactoryContent plists are excluded in --rest so iOS jobs stay active."""
        script = Path(__file__).with_name('mkjobs.py')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'ios'
            daemons = root / 'System/Library/LaunchDaemons'
            daemons.mkdir(parents=True)
            for name in ('sysdiagnosed', 'corerepaird', 'sysmond', 'systemstatusd', 'logd'):
                prog = root / 'usr/libexec' / name
                prog.parent.mkdir(parents=True, exist_ok=True)
                prog.touch()

            plists = {
                'com.apple.sysdiagnose.darwinos.plist': {
                    'Label': 'com.apple.sysdiagnose', 'Program': '/usr/libexec/sysdiagnosed',
                    'MachServices': {'com.apple.sysdiagnose.service.xpc': True},
                    '_LimitLoadToVariant': ['IsDarwinOS'],
                },
                'com.apple.sysdiagnose.plist': {
                    'Label': 'com.apple.sysdiagnose', 'Program': '/usr/libexec/sysdiagnosed',
                    'MachServices': {'com.apple.sysdiagnose.service.xpc': True},
                    '_LimitLoadFromVariant': 'IsDarwinOS',
                },
                'com.apple.corerepaird.darwinos.plist': {
                    'Label': 'com.apple.corerepaird', 'Program': '/usr/libexec/corerepaird',
                    'MachServices': {'com.apple.corerepair': True},
                    '_LimitLoadToVariant': 'IsDarwinOS',
                },
                'com.apple.corerepaird.plist': {
                    'Label': 'com.apple.corerepaird', 'Program': '/usr/libexec/corerepaird',
                    'MachServices': {'com.apple.corerepair': True},
                    '_LimitLoadFromVariant': 'IsDarwinOS',
                },
                'com.apple.sysmond.darwinos.plist': {
                    'Label': 'com.apple.sysmond', 'Program': '/usr/libexec/sysmond',
                    'MachServices': {'com.apple.sysmond': True},
                    '_LimitLoadToVariant': 'IsDarwinOS',
                },
                'com.apple.systemstatusd-nonui.plist': {
                    'Label': 'com.apple.systemstatusd', 'Program': '/usr/libexec/systemstatusd',
                    'MachServices': {'com.apple.systemstatus': True},
                    '_LimitLoadToVariant': 'HasFactoryContent',
                },
                'com.apple.systemstatusd.plist': {
                    'Label': 'com.apple.systemstatusd', 'Program': '/usr/libexec/systemstatusd',
                    'MachServices': {'com.apple.systemstatus': True},
                    '_LimitLoadFromVariant': 'HasFactoryContent',
                },
                'com.apple.logd.plist': {
                    'Label': 'com.apple.logd', 'Program': '/usr/libexec/logd',
                    'MachServices': {'com.apple.logd': True},
                    '_LimitLoadToVariant': 'HasFullLogging',
                },
            }
            for fname, body in plists.items():
                (daemons / fname).write_bytes(plistlib.dumps(body))

            dest = Path(directory) / 'out'
            subprocess.run([sys.executable, str(script), '--rest', str(root), str(dest)],
                           check=True, env=dict(os.environ, ALLOW=''),
                           stdout=subprocess.DEVNULL)
            generated = {p.name for p in dest.iterdir()}
            self.assertEqual(generated, {
                'com.apple.sysdiagnose.plist',
                'com.apple.corerepaird.plist',
                'com.apple.systemstatusd.plist',
                'com.apple.logd.plist',
            })

    def test_mkcache_excludes_jetsamproperties_plists(self):
        """mkcache.py keeps com.apple.jetsamproperties.*.plist out of cache['LaunchDaemons']."""
        mkcache = Path(__file__).with_name('mkcache.py')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apple_cache = root / 'apple.plist'
            apple_cache.write_bytes(plistlib.dumps({
                'LaunchDaemons': {'/System/Library/LaunchDaemons/com.apple.old.plist': {'Label': 'com.apple.old'}},
                'VersionNumber': 7,
            }, fmt=plistlib.FMT_BINARY))
            jobs = root / 'LaunchDaemons'
            jobs.mkdir()
            (jobs / 'com.apple.demo.plist').write_bytes(plistlib.dumps({
                'Label': 'com.apple.demo', 'Program': '/usr/libexec/demo',
            }, fmt=plistlib.FMT_BINARY))
            (jobs / 'com.apple.jetsamproperties.V57.plist').write_bytes(plistlib.dumps({
                'Version4': {'System': {'Override': {'Global': {'UserReclaimableLimit': 58}}}},
            }, fmt=plistlib.FMT_BINARY))
            out = root / 'out.plist'
            subprocess.run([sys.executable, str(mkcache), str(apple_cache), str(jobs), str(out)],
                           check=True, stdout=subprocess.DEVNULL)
            cache = plistlib.loads(out.read_bytes())
            self.assertEqual(list(cache['LaunchDaemons'].keys()),
                             ['/System/Library/LaunchDaemons/com.apple.demo.plist'])
            self.assertEqual(cache['VersionNumber'], 7)

    def test_rest_retains_calaccessd_notifyd_matching(self):
        """mkjobs.py --rest preserves com.apple.calaccessd's notifyd triggers for Calendar alerts."""
        script = Path(__file__).with_name('mkjobs.py')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'ios'
            daemons = root / 'System/Library/LaunchDaemons'
            daemons.mkdir(parents=True)
            binary = root / 'usr/libexec/calworker'
            binary.parent.mkdir(parents=True)
            binary.touch()
            notify_events = {
                'com.apple.springboard.finishedstartup': {'Notification': 'com.apple.springboard.finishedstartup'},
                'com.apple.mobile.keybagd.first_unlock': {'Notification': 'com.apple.mobile.keybagd.first_unlock'},
                'SignificantTimeChangeNotification': {'Notification': 'SignificantTimeChangeNotification'},
                '_CalDatabaseChangedNotification': {'Notification': '_CalDatabaseChangedNotification'},
            }
            activity = {'com.apple.calendar.daemon.occurrencecacheupdate': {'Interval': 86400}}
            for label in ('com.apple.calaccessd', 'com.example.other'):
                job = {
                    'Label': label,
                    'Program': '/usr/libexec/calworker',
                    'MachServices': {label: True},
                    'RunAtLoad': True,
                    'KeepAlive': True,
                    'EnablePressuredExit': True,
                    'LaunchEvents': {
                        'com.apple.notifyd.matching': notify_events,
                        'com.apple.xpc.activity': activity,
                        'com.apple.bg.system.task': {'com.example.bg': {'Priority': 'Utility'}},
                    },
                }
                (daemons / (label + '.plist')).write_bytes(plistlib.dumps(job))

            dest = Path(directory) / 'jobs'
            subprocess.run([sys.executable, str(script), '--rest', str(root), str(dest)],
                           check=True, stdout=subprocess.DEVNULL)

            cal = plistlib.loads((dest / 'com.apple.calaccessd.plist').read_bytes())
            self.assertEqual(cal['LaunchEvents'], {
                'com.apple.xpc.activity': activity,
                'com.apple.notifyd.matching': notify_events,
            })
            self.assertNotIn('RunAtLoad', cal)
            self.assertNotIn('KeepAlive', cal)
            self.assertTrue(cal['EnablePressuredExit'])

            other = plistlib.loads((dest / 'com.example.other.plist').read_bytes())
            self.assertEqual(other['LaunchEvents'], {'com.apple.xpc.activity': activity})

        # Also validate against the extracted 23G90 rootfs when present locally.
        rootfs = Path(__file__).resolve().parent.parent / 'ios26/rootfs'
        if (rootfs / 'System/Library/LaunchDaemons/com.apple.calaccessd.plist').is_file():
            with tempfile.TemporaryDirectory() as directory:
                dest = Path(directory) / 'jobs'
                subprocess.run([sys.executable, str(script), '--rest', str(rootfs), str(dest)],
                               check=True, stdout=subprocess.DEVNULL)
                cal = plistlib.loads((dest / 'com.apple.calaccessd.plist').read_bytes())
                cal_notify = cal.get('LaunchEvents', {}).get('com.apple.notifyd.matching', {})
                for key in (
                    'com.apple.springboard.finishedstartup',
                    'com.apple.mobile.keybagd.first_unlock',
                    'SignificantTimeChangeNotification',
                    'com.apple.mobilecal.timezonechanged',
                    '_CalDatabaseChangedNotification',
                ):
                    self.assertIn(key, cal_notify)
                assets = plistlib.loads((dest / 'com.apple.assetsd.plist').read_bytes())
                assets_bg = assets.get('LaunchEvents', {}).get('com.apple.bg.system.task', {})
                self.assertEqual(list(assets_bg.keys()), ['com.apple.assetsd.PhotosSearchIndexing.fastpass'])


if __name__ == '__main__':
    unittest.main()
