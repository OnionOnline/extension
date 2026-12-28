"""Run the native suite and require real round trips before packaging a connector."""

import os
import unittest
from pathlib import Path


class EngineResults(unittest.TextTestResult):
	def __init__(self, *args, **kwargs):
		super().__init__(*args, **kwargs)
		self.missing = {
			'test_engines.EngineTests.test_rpgp_v6',
			'test_host.HostTests.test_gpg_round_trip',
			'test_host.HostTests.test_sign_message',
		}
		if os.name == 'nt':
			# Windows CI supplies a pinned GnuPG with LibrePGP support.
			self.missing.add('test_engines.EngineTests.test_librepgp')

	def addSuccess(self, test):
		self.missing.discard(test.id())
		super().addSuccess(test)

	def wasSuccessful(self):
		return not self.missing and super().wasSuccessful()


if __name__ == '__main__':
	suite = unittest.defaultTestLoader.discover(str(Path(__file__).resolve().parents[1] / 'native'))
	result = unittest.TextTestRunner(verbosity=2, resultclass=EngineResults).run(suite)
	if result.missing:
		raise SystemExit('Required engine tests did not pass: ' + ', '.join(sorted(result.missing)))
	raise SystemExit(0 if result.wasSuccessful() else 1)
