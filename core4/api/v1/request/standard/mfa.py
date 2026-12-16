#
# Copyright 2018 Plan.Net Business Intelligence GmbH & Co. KG
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""
Second-factor (TOTP) endpoints for the core4 login.

* ``POST /core4/api/v1/mfa/verify`` exchanges the short-lived ``mfa``
  intermediate token (issued by :class:`.LoginHandler` after a correct
  password) plus a TOTP or recovery code for a full access token.
* ``GET /core4/api/v1/mfa/enroll`` and ``POST /core4/api/v1/mfa/enroll`` let a
  logged-in user set up TOTP for their own account.

The per-account state lives in ``sys.mfa`` (see :mod:`core4.util.mfa`).
"""
import re

from tornado.web import HTTPError

import core4.util.mfa
import core4.util.node
from core4.api.v1.request.main import CoreRequestHandler
from core4.api.v1.request.role.model import CoreRole


class MfaVerifyHandler(CoreRequestHandler):
    """
    Second step of the login: exchange the ``mfa`` intermediate token and a
    second factor for a full access token.
    """
    title = "MFA Verify Handler"
    author = "mra"
    protected = False

    async def post(self):
        """
        Methods:
            POST /core4/api/v1/mfa/verify

        Parameters:
            - mfa_token (str): the intermediate token from ``/login``
            - code (str): a TOTP code, or
            - recovery (str): a one-time recovery code

        Returns:
            data element with the full access ``token``

        Raises:
            401: Unauthorized (wrong/expired token or code, or account locked)
        """
        mfa_token = self.get_argument("mfa_token", default=None)
        code = self.get_argument("code", default=None)
        recovery = self.get_argument("recovery", default=None)
        if not mfa_token or (not code and not recovery):
            raise HTTPError(400)
        # parse_token: {} on expired -> no name -> 401; raises 500 on a forged
        # signature.
        payload = self.parse_token(mfa_token)
        if payload.get("purpose") != "mfa":
            self.logger.warning("mfa verify rejected: purpose [%s]",
                                payload.get("purpose"))
            raise HTTPError(401)
        name = payload.get("name")
        if not name:
            raise HTTPError(401)
        username = re.compile("^" + re.escape(name) + "$", re.IGNORECASE)
        user = await CoreRole.find_one(name=username)
        if user is None:
            self.logger.warning("mfa verify: user [%s] not found", name)
            raise HTTPError(401)

        coll = self.config.sys.mfa.connect_async()
        mfa_doc = await core4.util.mfa.load(coll, user._id)
        if not core4.util.mfa.requires_mfa(mfa_doc):
            # Konto verlangt gar kein MFA -> an dieser Stelle nichts zu tun.
            self.logger.warning("mfa verify: account [%s] has no mfa", name)
            raise HTTPError(401)
        if core4.util.mfa.is_locked(mfa_doc):
            self.logger.warning("mfa verify: account [%s] is locked", name)
            raise HTTPError(401)

        amr = None
        if code:
            secret = core4.util.mfa.decrypt_secret(
                self.config.api.mfa.secret_key, mfa_doc["totp_secret"])
            window = self.config.api.mfa.window
            step = core4.util.mfa.verify_totp(secret, code, window=window)
            if step is not None and await core4.util.mfa.record_success(
                    coll, user._id, step):
                amr = ["pwd", "otp"]
        if amr is None and recovery:
            if await core4.util.mfa.consume_recovery(coll, user._id, recovery):
                amr = ["pwd", "recovery"]

        if amr is None:
            locked = await core4.util.mfa.record_failure(
                coll, user._id,
                self.config.api.mfa.max_attempts,
                self.config.api.mfa.lockout)
            self.logger.warning(
                "mfa verify failed for [%s]%s", name,
                " (now locked)" if locked else "")
            raise HTTPError(401)

        token = self.create_token(user.name, amr=amr)
        self.current_user = user.name
        await user.login()
        self.logger.info("mfa verify ok for [%s] via %s", name, amr)
        return self.reply({"token": token})


class MfaEnrollHandler(CoreRequestHandler):
    """
    Let the logged-in user set up TOTP for their own account.

    ``GET`` starts enrollment and returns the provisioning URI, the secret and
    the one-time recovery codes (shown once). ``POST`` confirms a TOTP code and
    switches ``mfa_required`` on.
    """
    title = "MFA Enroll Handler"
    author = "mra"

    async def get(self):
        """
        Start TOTP enrollment for the current user.

        Returns:
            data element with ``provisioning_uri``, ``secret`` and
            ``recovery_codes`` (shown only here, store them safely)

        Raises:
            400: MFA is not configured on this server (no encryption key)
        """
        secret_key = self.config.api.mfa.secret_key
        try:
            # fail early and clearly if the server has no encryption key
            core4.util.mfa.encrypt_secret(secret_key, "TESTTESTTESTTEST")
        except core4.util.mfa.MfaError as exc:
            raise HTTPError(400, str(exc))

        totp_secret = core4.util.mfa.new_totp_secret()
        clear_codes, hashed_codes = core4.util.mfa.generate_recovery_codes()
        enc = core4.util.mfa.encrypt_secret(secret_key, totp_secret)
        coll = self.config.sys.mfa.connect_async()
        # pending enrollment: stored but not yet required until POST confirms
        await coll.update_one(
            {"_id": self.user._id},
            {"$set": {
                "totp_secret": enc,
                "recovery_codes": hashed_codes,
                "enrolled": False,
                "mfa_required": False,
                "last_step": 0,
                "attempts": 0,
                "locked_until": None,
                "updated": core4.util.node.mongo_now(),
            },
             "$setOnInsert": {"created": core4.util.node.mongo_now()}},
            upsert=True)
        uri = core4.util.mfa.provisioning_uri(
            totp_secret, self.user.name, self.config.api.mfa.issuer)
        self.logger.info("mfa enrollment started for [%s]", self.user.name)
        return self.reply({
            "provisioning_uri": uri,
            "secret": totp_secret,
            "recovery_codes": clear_codes,
        })

    async def post(self):
        """
        Confirm enrollment with a TOTP code and switch ``mfa_required`` on.

        Parameters:
            - code (str): a TOTP code from the authenticator app

        Raises:
            400: no pending enrollment, or no code
            401: the code is wrong
        """
        code = self.get_argument("code", default=None)
        if not code:
            raise HTTPError(400, "code required")
        coll = self.config.sys.mfa.connect_async()
        mfa_doc = await core4.util.mfa.load(coll, self.user._id)
        if not mfa_doc or not mfa_doc.get("totp_secret"):
            raise HTTPError(400, "no pending enrollment")
        secret = core4.util.mfa.decrypt_secret(
            self.config.api.mfa.secret_key, mfa_doc["totp_secret"])
        step = core4.util.mfa.verify_totp(
            secret, code, window=self.config.api.mfa.window)
        if step is None:
            raise HTTPError(401, "wrong code")
        # last_step bewusst NICHT auf den Bestaetigungs-Schritt setzen: sonst
        # ist der erste echte Login im selben 30-Sekunden-Fenster (gleicher
        # Code) durch den Replay-Schutz blockiert. Der Replay-Schutz greift ab
        # dem ersten verbrauchten Login-Schritt.
        await coll.update_one(
            {"_id": self.user._id},
            {"$set": {"enrolled": True, "mfa_required": True,
                      "updated": core4.util.node.mongo_now()}})
        self.logger.info("mfa enrollment confirmed for [%s], mfa_required on",
                         self.user.name)
        return self.reply("OK")
