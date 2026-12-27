import importlib.util
import json
import os
import platform
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
import install
import registration

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'setup-native.py'
spec = importlib.util.spec_from_file_location('setup_native', SCRIPT)
setup_native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup_native)


class SetupTests(unittest.TestCase):
	def test_host_files_remain_after_source_is_removed(self):
		with tempfile.TemporaryDirectory() as directory:
			root = Path(directory)
			source = root / 'clone' / 'native'
			source.mkdir(parents=True)
			(source / 'host.py').write_text('#!/usr/bin/env python3\n')
			stable = root / 'installed'
			stable.mkdir()
			(stable / 'pgp_backend.py').write_text('OLD = True\n')
			with install.Installation() as tx:
				host = registration.install_host_files(source, 'Linux', stable, tx, setup_native.package)
			self.assertEqual(host, stable / 'host.py')
			self.assertTrue(os.access(host, os.X_OK))
			self.assertFalse((stable / 'pgp_backend.py').exists())
			for file in source.iterdir():
				file.unlink()
			source.rmdir()
			self.assertTrue(host.is_file())

	def test_runtime_replacement_is_transactional(self):
		with tempfile.TemporaryDirectory() as directory:
			root = Path(directory)
			runtime = root / 'host-runtime'
			runtime.mkdir()
			(runtime / 'old').write_text('working')
			source = root / 'incoming'
			source.mkdir()
			(source / 'new').write_text('updated')
			with self.assertRaises(RuntimeError):
				with install.Installation() as tx:
					tx.runtime(root, source)
					self.assertFalse((runtime / 'old').exists())
					raise RuntimeError('failed smoke test')
			self.assertEqual((runtime / 'old').read_text(), 'working')
			with install.Installation() as tx:
				tx.runtime(root, source)
			self.assertEqual((runtime / 'new').read_text(), 'updated')
			self.assertFalse((runtime / 'old').exists())
			with install.Installation() as tx:
				tx.runtime(root)
			self.assertFalse(runtime.exists())

	def test_manifest_can_point_to_installed_host(self):
		if platform.system() == 'Windows':
			self.skipTest('Windows registration uses the registry')
		with tempfile.TemporaryDirectory() as directory:
			home = Path(directory)
			host = home / 'stable' / 'host.py'
			host.parent.mkdir()
			host.write_text('#!/usr/bin/env python3\n')
			env = {**os.environ, 'HOME': directory, 'XDG_CONFIG_HOME': str(home / '.config')}
			subprocess.run([sys.executable, str(Path(__file__).parent / 'install.py'),
				'--browser', 'chrome', '--extension-id', 'a' * 32, '--host-path', str(host)],
				check=True, capture_output=True, env=env)
			subprocess.run([sys.executable, str(Path(__file__).parent / 'install.py'),
				'--browser', 'chrome', '--extension-id', 'b' * 32, '--host-path', str(host)],
				check=True, capture_output=True, env=env)
			manifest = home / ('Library/Application Support/Google/Chrome/NativeMessagingHosts'
				if platform.system() == 'Darwin' else '.config/google-chrome/NativeMessagingHosts') / 'email.onion.gpg.json'
			self.assertEqual(json.loads(manifest.read_text())['path'], str(host))
			self.assertEqual(json.loads(manifest.read_text())['allowed_origins'],
				[f'chrome-extension://{"a" * 32}/', f'chrome-extension://{"b" * 32}/'])
			credentials = json.loads((host.parent / 'auth.json').read_text())['callers']
			self.assertEqual(set(credentials), {f'chrome-extension://{"a" * 32}/', f'chrome-extension://{"b" * 32}/'})
			self.assertTrue(all(entry == {'pending': True} for entry in credentials.values()))


if __name__ == '__main__':
	unittest.main()
