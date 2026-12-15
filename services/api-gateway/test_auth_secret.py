"""Dependency-free checks for the v1 JWT secret fail-closed policy.

The real auth module imports PyJWT and python-dotenv. This test stubs those
modules so the startup policy can be exercised in CI without installing the v1
dependency set.
"""

import importlib.util
import os
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

AUTH_PATH = Path(__file__).with_name("auth.py")


def load_auth():
    for name in ("auth", "jwt", "dotenv"):
        sys.modules.pop(name, None)

    jwt_module = types.ModuleType("jwt")
    jwt_module.PyJWTError = Exception
    jwt_module.encode = lambda *args, **kwargs: "token"
    jwt_module.decode = lambda *args, **kwargs: {}
    dotenv = types.ModuleType("dotenv")
    dotenv.load_dotenv = lambda: None
    sys.modules["jwt"] = jwt_module
    sys.modules["dotenv"] = dotenv

    spec = importlib.util.spec_from_file_location("auth", AUTH_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class AuthSecretPolicyTests(unittest.TestCase):
    def test_missing_secret_fails_closed(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "JWT_SECRET"):
                load_auth()

    def test_placeholder_secret_fails_closed(self):
        with mock.patch.dict(
            os.environ, {"JWT_SECRET": "your-secret-key-here"}, clear=True
        ):
            with self.assertRaisesRegex(RuntimeError, "JWT_SECRET"):
                load_auth()

    def test_short_secret_fails_closed(self):
        with mock.patch.dict(os.environ, {"JWT_SECRET": "too-short"}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "JWT_SECRET"):
                load_auth()

    def test_strong_secret_loads(self):
        secret = "a" * 64
        with mock.patch.dict(os.environ, {"JWT_SECRET": secret}, clear=True):
            auth = load_auth()
        self.assertEqual(auth.SECRET_KEY, secret)


if __name__ == "__main__":
    unittest.main()
