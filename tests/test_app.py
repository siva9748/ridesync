"""Comprehensive security, privacy, matching, anti-spam, and realtime QA tests
for RideSync (SSN / SNUC Privacy-First Carpool Coordination PWA).

Run with:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import tempfile
import unittest
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from starlette.testclient import TestClient

os.environ.setdefault("APP_ENV", "development")
os.environ.setdefault("ENABLE_DEV_AUTH", "true")

from app import antispam, auth, config  # noqa: E402
from app.main import create_app  # noqa: E402


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sign_rs256_jwt(priv_key, header: dict, payload: dict) -> str:
    h_b64 = _b64u(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = priv_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{h_b64}.{p_b64}.{_b64u(sig)}"


class CarpoolPWATestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="ridesync_test_"))
        self.db_path = self.tmpdir / "test_ridesync.db"
        antispam.reset_chat_rate_limits()
        antispam.reset_geofence_rate_limits()
        self.app = create_app(db_path=self.db_path, purge_interval_seconds=0)
        self.db = self.app.state.db

    def tearDown(self) -> None:
        antispam.reset_chat_rate_limits()
        antispam.reset_geofence_rate_limits()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _new_client(
        self, email: str | None = None, alias: str | None = None, verify_geo: bool = True
    ) -> TestClient:
        client = TestClient(self.app)
        if email:
            payload = {"email": email}
            if alias:
                payload["alias"] = alias
            resp = client.post("/api/auth/dev-login", json=payload)
            self.assertEqual(resp.status_code, 200, resp.text)
            if verify_geo:
                geo = client.post(
                    "/api/auth/verify-location",
                    json={"lat": 12.7520, "lng": 80.1973, "accuracy": 20},
                )
                self.assertEqual(geo.status_code, 200, geo.text)
        return client

    @staticmethod
    def _window(offset_mins: int = 120, duration_mins: int = 30) -> tuple[str, str]:
        now = datetime.now(timezone.utc)
        return (
            (now + timedelta(minutes=offset_mins)).isoformat(),
            (now + timedelta(minutes=offset_mins + duration_mins)).isoformat(),
        )

    # ------------------------------------------------------------------
    # 1. Zero-PII Auth, Data Audit, DELETE /api/me & Microsoft OIDC
    # ------------------------------------------------------------------

    def test_zero_pii_auth_and_sqlite_isolation(self) -> None:
        raw_email = "ananya.secretname2026@snuchennai.edu.in"
        c = self._new_client(raw_email, "MintOtter")

        self.assertEqual(
            TestClient(self.app).post("/api/auth/dev-login", json={"email": "outsider@gmail.com"}).status_code,
            400,
        )
        self.assertEqual(
            TestClient(self.app)
            .post("/api/auth/dev-login", json={"email": "fake@snuchennai.edu.in.evil.com"})
            .status_code,
            400,
        )

        audit = c.get("/api/me/data-audit").json()
        self.assertFalse(audit["privacy_guarantee"]["email_stored"])
        self.assertFalse(audit["privacy_guarantee"]["gps_location_stored"])
        self.assertIn("openid email", audit["privacy_guarantee"]["microsoft_graph_access"])
        self.assertEqual(audit["exact_db_record"]["campus"], "SNUC")
        self.assertIsNotNone(audit["exact_db_record"]["geofence_expires_at"])
        self.assertNotIn(raw_email, json.dumps(audit))

        ssn_client = self._new_client("kavya@ssn.edu.in", "CoralComet")
        self.assertEqual(ssn_client.get("/api/me").json()["user"]["campus"], "SSN")

        with self.db.connection() as conn:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        raw_bytes = self.db_path.read_bytes()
        self.assertNotIn(b"ananya.secretname2026", raw_bytes)
        self.assertNotIn(b"kavya@ssn.edu.in", raw_bytes)

    def test_delete_account_cascades_and_clears_session(self) -> None:
        ws, we = self._window(90, 30)
        u = self._new_client("delme@snuchennai.edu.in", "DeleteMe")
        u.post(
            "/api/rides",
            json={"visibility": "PUBLIC_BOARD", "spot_code": "AIRPORT", "window_start": ws, "window_end": we},
        )
        del_resp = u.delete("/api/me")
        self.assertEqual(del_resp.status_code, 200)
        self.assertTrue(del_resp.json()["deleted"])
        self.assertEqual(u.get("/api/me").status_code, 401)
        with self.db.connection() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM anon_users").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM rides").fetchone()[0], 0)

    def test_microsoft_oidc_login_url_pkce_and_jwt_verification(self) -> None:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub_nums = priv.public_key().public_numbers()
        n_bytes = pub_nums.n.to_bytes((pub_nums.n.bit_length() + 7) // 8, "big")
        e_bytes = pub_nums.e.to_bytes((pub_nums.e.bit_length() + 7) // 8, "big")
        jwk = {"kty": "RSA", "use": "sig", "kid": "test-kid-1", "n": _b64u(n_bytes), "e": _b64u(e_bytes)}

        snuc_tid = "11111111-2222-3333-4444-555555555555"
        with (
            patch.object(config, "AZURE_CLIENT_ID", "test-client-id"),
            patch.object(config, "AZURE_CLIENT_SECRET", "test-client-secret"),
            patch.object(config, "AZURE_TENANT_ID", "common"),
            patch.object(config, "AZURE_ALLOWED_TENANT_IDS", (snuc_tid,)),
            patch.object(config, "MICROSOFT_AUTH_CONFIGURED", True),
            patch.object(config, "ENABLE_DEV_AUTH", False),
        ):
            self.assertEqual(
                TestClient(self.app).post("/api/auth/dev-login", json={"email": "a@snuchennai.edu.in"}).status_code,
                403,
            )

            login_url, signed_cookie = auth.create_microsoft_login_url()
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(login_url).query)
            self.assertEqual(qs["scope"], ["openid email"])
            self.assertEqual(qs["code_challenge_method"], ["S256"])

            saved = auth._oauth_signer.loads(signed_cookie)
            self.assertEqual(
                qs["code_challenge"][0],
                _b64u(hashlib.sha256(saved["code_verifier"].encode("ascii")).digest()),
            )

            now = int(datetime.now(timezone.utc).timestamp())
            base_claims = {
                "aud": "test-client-id",
                "iss": f"https://login.microsoftonline.com/{snuc_tid}/v2.0",
                "tid": snuc_tid,
                "nonce": saved["nonce"],
                "exp": now + 600,
                "iat": now - 5,
                "oid": "oid-student-001",
                "email": "student@snuchennai.edu.in",
            }
            valid_jwt = _sign_rs256_jwt(priv, {"alg": "RS256", "kid": "test-kid-1"}, base_claims)
            self.assertEqual(auth._verify_rs256_jwt(valid_jwt, [jwk], saved["nonce"])["oid"], "oid-student-001")

            # Reject consumer tenant, foreign tenant, and alg=none
            consumer_jwt = _sign_rs256_jwt(
                priv,
                {"alg": "RS256", "kid": "test-kid-1"},
                {**base_claims, "tid": config.MICROSOFT_CONSUMER_TENANT_ID, "iss": f"https://login.microsoftonline.com/{config.MICROSOFT_CONSUMER_TENANT_ID}/v2.0"},
            )
            with self.assertRaises(auth.AuthError):
                auth._verify_rs256_jwt(consumer_jwt, [jwk], saved["nonce"])

            foreign_tid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
            foreign_jwt = _sign_rs256_jwt(
                priv,
                {"alg": "RS256", "kid": "test-kid-1"},
                {**base_claims, "tid": foreign_tid, "iss": f"https://login.microsoftonline.com/{foreign_tid}/v2.0"},
            )
            with self.assertRaises(auth.AuthError):
                auth._verify_rs256_jwt(foreign_jwt, [jwk], saved["nonce"])

            none_jwt = _sign_rs256_jwt(priv, {"alg": "none", "kid": "test-kid-1"}, base_claims)
            with self.assertRaises(auth.AuthError):
                auth._verify_rs256_jwt(none_jwt, [jwk], saved["nonce"])

            mock_resp = unittest.mock.MagicMock()
            mock_resp.status_code = 200
            mock_resp.json.return_value = {"id_token": valid_jwt}
            mock_client = AsyncMock()
            mock_client.__aenter__.return_value = mock_client
            mock_client.post.return_value = mock_resp

            import asyncio

            with (
                patch("app.auth.httpx.AsyncClient", return_value=mock_client),
                patch("app.auth._fetch_microsoft_jwks", new=AsyncMock(return_value=[jwk])),
            ):
                subject_hmac, campus = asyncio.run(
                    auth.exchange_microsoft_code("auth-code-123", signed_cookie, saved["state"])
                )
            self.assertEqual(campus, "SNUC")
            self.assertEqual(subject_hmac, auth.compute_subject_hmac(f"ms:{snuc_tid}:oid-student-001"))

    # ------------------------------------------------------------------
    # 2. Simplified Scope: SSN Main Gate, Preferred App, No Fares/Mode
    # ------------------------------------------------------------------

    def test_catalog_preferred_app_no_fares_and_share_link(self) -> None:
        cat = TestClient(self.app).get("/api/catalog").json()
        self.assertEqual([z["code"] for z in cat["pickup_zones"]], ["SSN_MAIN_GATE"])
        self.assertEqual(cat["default_pickup_zone"], "SSN_MAIN_GATE")
        self.assertEqual([a["code"] for a in cat["preferred_apps"]], ["TAXI", "AUTO"])
        self.assertNotIn("est_solo_fare", cat["spots"][0])

        ws, we = self._window(90, 30)
        u = self._new_client("app1@snuchennai.edu.in", "AppTester")
        # Invalid preferred_app rejected
        self.assertEqual(
            u.post("/api/rides", json={"spot_code": "AIRPORT", "preferred_app": "LYFT", "window_start": ws, "window_end": we}).status_code,
            400,
        )
        # Valid preferred_app stored; no fare_estimate or mode returned
        ride = u.post(
            "/api/rides",
            json={
                "visibility": "PUBLIC_BOARD",
                "spot_code": "AIRPORT",
                "preferred_app": "RAPIDO",
                "window_start": ws,
                "window_end": we,
            },
        ).json()["ride"]
        self.assertEqual(ride["pickup_zone"], "SSN_MAIN_GATE")
        self.assertEqual(ride["pickup_label"], "SSN Main Gate")
        self.assertEqual(ride["preferred_app"], "RAPIDO")
        self.assertNotIn("fare_estimate", ride)
        self.assertNotIn("mode", ride)

        # Shareable /r/{ride_id} redirects cleanly
        redir = TestClient(self.app).get(f"/r/{ride['id']}", follow_redirects=False)
        self.assertEqual(redir.status_code, 302)
        self.assertIn(f"ride={ride['id']}", redir.headers["location"])

        # Campus impact exposes only rides_completed (no INR savings)
        impact = u.get("/api/pulse").json()["campus_impact"]
        self.assertIn("rides_completed", impact)
        self.assertNotIn("estimated_inr_saved", impact)

    # ------------------------------------------------------------------
    # 3. Custom Destinations (Validation, Normalization, No En-Route)
    # ------------------------------------------------------------------

    def test_custom_destination_validation_and_private_beacon_matching(self) -> None:
        ws, we = self._window(120, 30)
        a = self._new_client("cust_a@snuchennai.edu.in", "CustA")
        b = self._new_client("cust_b@ssn.edu.in", "CustB")
        c = self._new_client("cust_c@snuchennai.edu.in", "CustC")

        # Reject URLs, emails, and phone numbers in custom destinations
        for bad in ("https://spam.com", "call 9876543210", "me@example.com", "x" * 60):
            r = a.post(
                "/api/rides",
                json={"custom_destination": bad, "window_start": ws, "window_end": we},
            )
            self.assertEqual(r.status_code, 400, bad)

        # Alice emits Private Beacon to "Besant Nagar"
        ra = a.post(
            "/api/rides",
            json={
                "visibility": "PRIVATE_BEACON",
                "custom_destination": "Besant Nagar",
                "allow_enroute": True,  # server forces False for custom spots
                "window_start": ws,
                "window_end": we,
            },
        )
        self.assertEqual(ra.status_code, 201)
        ride_a = ra.json()["ride"]
        self.assertEqual(ride_a["spot_code"], "CUSTOM:besant-nagar")
        self.assertTrue(ride_a["is_custom_spot"])
        self.assertFalse(ride_a["allow_enroute"])

        # Bob on preset ADYAR with allow_enroute=True must NOT match custom spot
        b.post(
            "/api/rides",
            json={
                "visibility": "PRIVATE_BEACON",
                "spot_code": "ADYAR",
                "allow_enroute": True,
                "window_start": ws,
                "window_end": we,
            },
        )
        self.assertEqual(b.get("/api/rides/mine").json()["radar_matches"], [])

        # Charlie emits Private Beacon with different casing & extra spaces -> EXACT match!
        c.post(
            "/api/rides",
            json={
                "visibility": "PRIVATE_BEACON",
                "custom_destination": "  besant   nagar  ",
                "window_start": ws,
                "window_end": we,
            },
        )
        c_matches = c.get("/api/rides/mine").json()["radar_matches"]
        self.assertEqual([m["id"] for m in c_matches], [ride_a["id"]])
        self.assertEqual(c_matches[0]["match_type"], "EXACT_SPOT")

        # Public custom destination appears in Browse custom_spots filter chips
        b.post(
            "/api/rides",
            json={
                "visibility": "PUBLIC_BOARD",
                "custom_destination": "T Nagar",
                "window_start": ws,
                "window_end": we,
            },
        )
        pub = c.get("/api/rides/public").json()
        self.assertIn("CUSTOM:t-nagar", [s["code"] for s in pub["custom_spots"]])

        # A rider who already posted a different custom destination can still JOIN another custom-destination ride
        host_mall = self._new_client("mallhost@snuchennai.edu.in", "MallHost")
        r_mall = host_mall.post(
            "/api/rides",
            json={"visibility": "PUBLIC_BOARD", "destination": "Central Mall", "window_start": ws, "window_end": we},
        )
        self.assertEqual(r_mall.status_code, 201, r_mall.text)
        mall_ride_id = r_mall.json()["ride"]["id"]

        r_other = c.post(
            "/api/rides",
            json={"visibility": "PUBLIC_BOARD", "destination": "Marina mall", "window_start": ws, "window_end": we},
        )
        self.assertEqual(r_other.status_code, 201, r_other.text)

        join_res = c.post(f"/api/rides/{mall_ride_id}/request", json={"request_type": "JOIN", "party_size": 1})
        self.assertEqual(join_res.status_code, 201, join_res.text)
        self.assertEqual(join_res.json()["request"]["requester_drop_spot"], "CUSTOM:central-mall")

    # ------------------------------------------------------------------
    # 4. Dual Visibility, Blind Radar, En-Route & Women-Only
    # ------------------------------------------------------------------

    def test_dual_visibility_blind_radar_enroute_and_women_only(self) -> None:
        ws, we = self._window(120, 30)
        alice = self._new_client("alice@snuchennai.edu.in", "Alice")
        bob = self._new_client("bob@ssn.edu.in", "Bob")
        charlie = self._new_client("charlie@snuchennai.edu.in", "Charlie")

        alice_ride_id = alice.post(
            "/api/rides",
            json={"visibility": "PRIVATE_BEACON", "spot_code": "AIRPORT", "window_start": ws, "window_end": we},
        ).json()["ride"]["id"]

        self.assertEqual(bob.get("/api/rides/public").json()["rides"], [])

        bob.post(
            "/api/rides",
            json={"visibility": "PRIVATE_BEACON", "spot_code": "EGMORE", "window_start": ws, "window_end": we},
        )
        self.assertEqual(bob.get("/api/rides/mine").json()["radar_matches"], [])
        self.assertEqual(
            bob.post(f"/api/rides/{alice_ride_id}/request", json={"request_type": "BEACON_PING"}).status_code,
            404,
        )

        charlie.post(
            "/api/rides",
            json={"visibility": "PRIVATE_BEACON", "spot_code": "AIRPORT", "window_start": ws, "window_end": we},
        )
        self.assertEqual(charlie.get("/api/rides/mine").json()["radar_matches"][0]["id"], alice_ride_id)

        # En-route corridor matching: ONLY when BOTH preset spots opt in
        bob.post(
            "/api/rides",
            json={"visibility": "PRIVATE_BEACON", "spot_code": "TAMBARAM", "allow_enroute": True, "window_start": ws, "window_end": we},
        )
        self.assertEqual(bob.get("/api/rides/mine").json()["radar_matches"], [])
        alice.post(
            "/api/rides",
            json={"visibility": "PRIVATE_BEACON", "spot_code": "AIRPORT", "allow_enroute": True, "window_start": ws, "window_end": we},
        )
        self.assertEqual(bob.get("/api/rides/mine").json()["radar_matches"][0]["match_type"], "EN_ROUTE_CORRIDOR")

        priya = self._new_client("priya@snuchennai.edu.in", "Priya")
        priya.post(
            "/api/rides",
            json={"visibility": "PUBLIC_BOARD", "spot_code": "AIRPORT", "gender_pref": "WOMEN_ONLY", "window_start": ws, "window_end": we},
        )
        self.assertNotIn("Priya", json.dumps(charlie.get("/api/rides/mine").json()["radar_matches"]))
        self.assertEqual(len(priya.get("/api/rides/public?women_only=true").json()["rides"]), 1)

    # ------------------------------------------------------------------
    # 5. Party of 2+, Waitlist, Group Merge & k-Anon Pulse
    # ------------------------------------------------------------------

    def test_party_size_waitlist_and_group_merge_2_plus_2(self) -> None:
        ws, we = self._window(120, 30)
        g1 = self._new_client("g1@snuchennai.edu.in", "GroupOne")
        g2 = self._new_client("g2@ssn.edu.in", "GroupTwo")
        solo = self._new_client("solo@snuchennai.edu.in", "SoloRider")

        r1 = g1.post(
            "/api/rides",
            json={"visibility": "PUBLIC_BOARD", "spot_code": "CENTRAL", "party_size": 2, "total_seats": 4, "window_start": ws, "window_end": we},
        ).json()["ride"]
        g2.post(
            "/api/rides",
            json={"visibility": "PUBLIC_BOARD", "spot_code": "CENTRAL", "party_size": 2, "total_seats": 4, "window_start": ws, "window_end": we},
        )

        merges = g2.get("/api/rides/mine").json()["merge_suggestions"]
        self.assertEqual(merges[0]["merge_preview"], {"combined_riders": 4})

        req = g2.post(f"/api/rides/{r1['id']}/request", json={"request_type": "GROUP_MERGE"}).json()["request"]
        resp = g1.post(f"/api/requests/{req['id']}/respond", json={"action": "ACCEPT"}).json()
        room_id = resp["room_id"]
        room = g1.get("/api/rooms/active").json()["room"]
        self.assertEqual(room["total_riders"], 4)
        self.assertEqual(room["seats_open"], 0)

        self.assertEqual(solo.post(f"/api/rides/{r1['id']}/waitlist").status_code, 201)
        leave = g2.post(f"/api/rooms/{room_id}/leave").json()
        self.assertEqual(leave["waitlist_notified"], 1)

    def test_k_anonymous_demand_pulse_threshold(self) -> None:
        ws, we = self._window(90, 30)
        u1 = self._new_client("k1@snuchennai.edu.in")
        u2 = self._new_client("k2@snuchennai.edu.in")
        u3 = self._new_client("k3@ssn.edu.in")

        u1.post("/api/rides", json={"spot_code": "KILAMBAKKAM", "party_size": 3, "total_seats": 4, "window_start": ws, "window_end": we})
        self.assertEqual(u1.get("/api/pulse").json()["hotspots"], [])
        u2.post("/api/rides", json={"spot_code": "KILAMBAKKAM", "window_start": ws, "window_end": we})
        self.assertEqual(u1.get("/api/pulse").json()["hotspots"], [])
        u3.post("/api/rides", json={"spot_code": "KILAMBAKKAM", "window_start": ws, "window_end": we})
        self.assertEqual(u1.get("/api/pulse").json()["hotspots"][0]["spot_code"], "KILAMBAKKAM")

    # ------------------------------------------------------------------
    # 6. All 6 Anti-Spam Defenses
    # ------------------------------------------------------------------

    def test_antispam_layer1_one_active_ride_per_user(self) -> None:
        ws, we = self._window(90, 30)
        u = self._new_client("s1@snuchennai.edu.in")
        self.assertFalse(u.post("/api/rides", json={"spot_code": "AIRPORT", "window_start": ws, "window_end": we}).json()["replaced_previous"])
        self.assertTrue(u.post("/api/rides", json={"spot_code": "AIRPORT", "window_start": ws, "window_end": we}).json()["replaced_previous"])
        with self.db.connection() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM rides WHERE status IN ('ACTIVE', 'FULL')").fetchone()[0], 1)

    def test_antispam_layer2_spot_switch_including_custom_and_cancel_repost(self) -> None:
        ws, we = self._window(90, 30)
        u = self._new_client("fisher@snuchennai.edu.in")
        r_a = u.post("/api/rides", json={"spot_code": "AIRPORT", "window_start": ws, "window_end": we})
        self.assertEqual(r_a.status_code, 201)
        u.delete(f"/api/rides/{r_a.json()['ride']['id']}")
        r_b = u.post("/api/rides", json={"custom_destination": "Besant Nagar", "window_start": ws, "window_end": we})
        self.assertEqual(r_b.status_code, 201)
        u.delete(f"/api/rides/{r_b.json()['ride']['id']}")
        r_c = u.post("/api/rides", json={"spot_code": "CENTRAL", "window_start": ws, "window_end": we})
        self.assertEqual(r_c.status_code, 201)
        u.delete(f"/api/rides/{r_c.json()['ride']['id']}")
        r_d = u.post("/api/rides", json={"spot_code": "TAMBARAM", "window_start": ws, "window_end": we})
        self.assertEqual(r_d.status_code, 429)

    def test_antispam_layer3_max_pending_join_requests(self) -> None:
        ws, we = self._window(90, 30)
        owners = [self._new_client(f"own{i}@snuchennai.edu.in") for i in range(4)]
        ride_ids = [
            c.post("/api/rides", json={"visibility": "PUBLIC_BOARD", "spot_code": "ADYAR", "window_start": ws, "window_end": we}).json()["ride"]["id"]
            for c in owners
        ]
        req_user = self._new_client("req@ssn.edu.in")
        for i in range(3):
            self.assertEqual(req_user.post(f"/api/rides/{ride_ids[i]}/request", json={}).status_code, 201)
        self.assertEqual(req_user.post(f"/api/rides/{ride_ids[3]}/request", json={}).status_code, 429)

    def test_antispam_layer4_chat_url_block_and_rate_limit(self) -> None:
        ws, we = self._window(90, 30)
        a = self._new_client("chat_a@snuchennai.edu.in", "Alpha")
        b = self._new_client("chat_b@ssn.edu.in", "Beta")
        ride_id = a.post("/api/rides", json={"visibility": "PUBLIC_BOARD", "spot_code": "VELACHERY", "window_start": ws, "window_end": we}).json()["ride"]["id"]
        req_id = b.post(f"/api/rides/{ride_id}/request", json={}).json()["request"]["id"]
        room_id = a.post(f"/api/requests/{req_id}/respond", json={"action": "ACCEPT"}).json()["room_id"]

        for bad_msg in ("Join https://evil.com", "bit.ly/abc", "t.me/spam"):
            self.assertEqual(a.post(f"/api/rooms/{room_id}/messages", json={"body": bad_msg}).status_code, 400)
        for i in range(10):
            self.assertEqual(a.post(f"/api/rooms/{room_id}/messages", json={"body": f"msg {i}"}).status_code, 201)
        self.assertEqual(a.post(f"/api/rooms/{room_id}/messages", json={"body": "11th"}).status_code, 429)

    def test_antispam_layer5_and_6_graceful_vs_late_cancel_and_consensus_flagging(self) -> None:
        ws_far, we_far = self._window(120, 30)
        host = self._new_client("host@snuchennai.edu.in", "Host")
        p1 = self._new_client("p1@ssn.edu.in", "PeerOne")
        p2 = self._new_client("p2@snuchennai.edu.in", "PeerTwo")

        ride_id = host.post("/api/rides", json={"visibility": "PUBLIC_BOARD", "spot_code": "GUINDY", "window_start": ws_far, "window_end": we_far}).json()["ride"]["id"]
        req1 = p1.post(f"/api/rides/{ride_id}/request", json={}).json()["request"]["id"]
        room_id = host.post(f"/api/requests/{req1}/respond", json={"action": "ACCEPT"}).json()["room_id"]
        self.assertTrue(p1.post(f"/api/rooms/{room_id}/leave").json()["graceful"])

        ws_soon, we_soon = self._window(15, 30)
        host2 = self._new_client("host2@snuchennai.edu.in", "HostTwo")
        bad_actor = self._new_client("noshow@ssn.edu.in", "NoShow")
        r_soon = host2.post("/api/rides", json={"visibility": "PUBLIC_BOARD", "spot_code": "GUINDY", "window_start": ws_soon, "window_end": we_soon}).json()["ride"]["id"]
        req_b = bad_actor.post(f"/api/rides/{r_soon}/request", json={}).json()["request"]["id"]
        room2_id = host2.post(f"/api/requests/{req_b}/respond", json={"action": "ACCEPT"}).json()["room_id"]
        req_p2 = p2.post(f"/api/rides/{r_soon}/request", json={}).json()["request"]["id"]
        host2.post(f"/api/requests/{req_p2}/respond", json={"action": "ACCEPT"})

        target_id = bad_actor.get("/api/me").json()["user"]["id"]
        self.assertFalse(host2.post(f"/api/rooms/{room2_id}/flag", json={"target_user_id": target_id, "reason": "NO_SHOW"}).json()["consensus_reached"])
        self.assertTrue(p2.post(f"/api/rooms/{room2_id}/flag", json={"target_user_id": target_id, "reason": "NO_SHOW"}).json()["consensus_reached"])
        self.assertFalse(bad_actor.post(f"/api/rooms/{room2_id}/leave").json()["graceful"])
        self.assertEqual(bad_actor.post("/api/rides", json={"spot_code": "GUINDY", "window_start": ws_far, "window_end": we_far}).status_code, 429)

    def test_antispam_layer6_hard_ttl_purge_expired(self) -> None:
        ws, we = self._window(90, 30)
        a = self._new_client("ttl_a@snuchennai.edu.in", "TtlA")
        b = self._new_client("ttl_b@ssn.edu.in", "TtlB")
        ride_id = a.post("/api/rides", json={"visibility": "PUBLIC_BOARD", "spot_code": "ADYAR", "window_start": ws, "window_end": we}).json()["ride"]["id"]
        req_id = b.post(f"/api/rides/{ride_id}/request", json={}).json()["request"]["id"]
        room_id = a.post(f"/api/requests/{req_id}/respond", json={"action": "ACCEPT"}).json()["room_id"]
        a.post(f"/api/rooms/{room_id}/messages", json={"body": "Temp msg"})

        past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        with self.db.connection() as conn:
            conn.execute("UPDATE rides SET expires_at = ?", (past,))
            conn.execute("UPDATE ride_rooms SET expires_at = ?", (past,))
            conn.execute("UPDATE ephemeral_messages SET expires_at = ?", (past,))

        stats = self.db.purge_expired()
        self.assertGreaterEqual(stats["messages_purged"], 1)
        self.assertGreaterEqual(stats["rooms_purged"], 1)
        self.assertGreaterEqual(stats["old_rides_purged"], 1)

    # ------------------------------------------------------------------
    # 7. Ride Room, Pre-Departure Check-In, WebSocket & Trip Completion
    # ------------------------------------------------------------------

    def test_ride_room_checkin_websocket_and_completion(self) -> None:
        ws, we = self._window(20, 30)
        a = self._new_client("ws_a@snuchennai.edu.in", "FalconA")
        b = self._new_client("ws_b@ssn.edu.in", "OtterB")
        c = self._new_client("ws_c@snuchennai.edu.in", "IntruderC")

        ride_id = a.post(
            "/api/rides",
            json={"visibility": "PUBLIC_BOARD", "spot_code": "AIRPORT", "preferred_app": "UBER", "window_start": ws, "window_end": we},
        ).json()["ride"]["id"]
        req_id = b.post(f"/api/rides/{ride_id}/request", json={}).json()["request"]["id"]
        room_id = a.post(f"/api/requests/{req_id}/respond", json={"action": "ACCEPT"}).json()["room_id"]

        with self.assertRaises(Exception):
            with c.websocket_connect(f"/ws/rooms/{room_id}"):
                pass

        with b.websocket_connect(f"/ws/rooms/{room_id}") as sock:
            self.assertEqual(sock.receive_json()["type"], "connected")
            sock.send_json({"type": "ping"})
            self.assertEqual(sock.receive_json()["type"], "pong")

            # Pre-departure "Still Going?" check-in broadcasts over WS
            ci = a.post(f"/api/rooms/{room_id}/check-in")
            self.assertEqual(ci.status_code, 200)
            self.assertEqual(sock.receive_json()["type"], "checkin_updated")
            self.assertEqual(sock.receive_json()["type"], "chat_message")

            # Roll-call +20m delay
            a.patch(f"/api/rooms/{room_id}/roll-call", json={"roll_call": "DELAYED", "delay_minutes": 20})
            self.assertEqual(sock.receive_json()["payload"]["delay_minutes"], 20)
            _ = sock.receive_json()

            # Cab plate + chat
            a.patch(f"/api/rooms/{room_id}/cab-plate", json={"cab_plate": "TN 07 CX 4821"})
            self.assertEqual(sock.receive_json()["payload"]["cab_plate"], "TN 07 CX 4821")
            _ = sock.receive_json()

            a.post(f"/api/rooms/{room_id}/messages", json={"body": "At SSN Main Gate"})
            self.assertEqual(sock.receive_json()["payload"]["body"], "At SSN Main Gate")

            # Complete trip
            comp = a.post(f"/api/rooms/{room_id}/complete").json()
            self.assertEqual(comp["status"], "COMPLETED")
            self.assertNotIn("estimated_inr_saved", comp)
            self.assertEqual(sock.receive_json()["type"], "room_completed")

        self.assertEqual(a.get("/api/me").json()["user"]["completed_rides"], 1)
        self.assertEqual(a.get("/api/pulse").json()["campus_impact"], {"rides_completed": 1})

    # ------------------------------------------------------------------
    # 8. Geofence Verification, Anti-Probing Rate Limit & TO_CAMPUS Gone
    # ------------------------------------------------------------------

    def test_geofence_verification_rate_limit_and_zero_gps_storage(self) -> None:
        ws, we = self._window(90, 30)
        u = self._new_client("geo_student@snuchennai.edu.in", "GeoTest", verify_geo=False)

        blocked = u.post("/api/rides", json={"spot_code": "AIRPORT", "window_start": ws, "window_end": we})
        self.assertEqual(blocked.status_code, 403)
        self.assertEqual(blocked.json().get("code"), "GEOFENCE_REQUIRED")

        # 1: outside campus -> 403
        self.assertEqual(
            u.post("/api/auth/verify-location", json={"lat": 13.0012, "lng": 80.2565, "accuracy": 25}).status_code,
            403,
        )
        # 2: indoor coarse accuracy -> 400 with indoor hint
        coarse = u.post("/api/auth/verify-location", json={"lat": 12.7520, "lng": 80.1973, "accuracy": 1200})
        self.assertEqual(coarse.status_code, 400)
        self.assertIn("indoor", coarse.json()["error"].lower())

        # 3: inside geofence -> 200 & zero GPS bytes stored
        ok = u.post("/api/auth/verify-location", json={"lat": 12.754321, "lng": 80.199876, "accuracy": 18})
        self.assertEqual(ok.status_code, 200)
        with self.db.connection() as conn:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        raw_bytes = self.db_path.read_bytes()
        self.assertNotIn(b"12.754321", raw_bytes)
        self.assertNotIn(b"80.199876", raw_bytes)

        # TO_CAMPUS rejected
        self.assertEqual(
            u.post("/api/rides", json={"direction": "TO_CAMPUS", "spot_code": "AIRPORT", "window_start": ws, "window_end": we}).status_code,
            400,
        )

        # Exhaust remaining anti-probing quota (4, 5, 6 succeed -> 7th returns 429)
        for _ in range(3):
            self.assertEqual(
                u.post("/api/auth/verify-location", json={"lat": 12.7520, "lng": 80.1973, "accuracy": 20}).status_code,
                200,
            )
        self.assertEqual(
            u.post("/api/auth/verify-location", json={"lat": 12.7520, "lng": 80.1973, "accuracy": 20}).status_code,
            429,
        )

        # Expired geofence timestamp cleared by purge_expired()
        old_ts = (datetime.now(timezone.utc) - timedelta(hours=config.GEOFENCE_VALID_HOURS + 1)).isoformat()
        with self.db.connection() as conn:
            conn.execute("UPDATE anon_users SET geofence_verified_at = ?", (old_ts,))
        self.db.purge_expired()
        self.assertFalse(u.get("/api/me").json()["user"]["geofence_verified"])

    # ------------------------------------------------------------------
    # 9. Security Headers & PWA Static Assets (v4, Sprite, No Fares)
    # ------------------------------------------------------------------

    def test_security_headers_and_pwa_assets(self) -> None:
        client = TestClient(self.app)
        hz = client.get("/healthz")
        self.assertEqual(hz.status_code, 200)
        self.assertEqual(hz.json(), {"ok": True, "db": "ok"})

        root = client.get("/")
        self.assertEqual(root.status_code, 200)
        self.assertIn("default-src 'self'", root.headers.get("content-security-policy", ""))
        self.assertEqual(root.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(root.headers.get("referrer-policy"), "no-referrer")

        # SVG sprite present; removed UI elements absent; v3 touch-ups present
        self.assertIn('<symbol id="ico-pin"', root.text)
        self.assertIn("Open Rides", root.text)
        self.assertIn("Official SNUC college mail", root.text)
        self.assertIn("My Rides", root.text)
        self.assertIn('id="btn-profile"', root.text)
        self.assertIn('id="post-women-only"', root.text)
        self.assertIn('id="modal-dm"', root.text)
        self.assertIn('id="modal-forgot"', root.text)
        self.assertIn('id="btn-theme-toggle"', root.text)
        self.assertIn("Group", root.text)
        self.assertNotIn('id="filter-women-only"', root.text)
        self.assertIn("Vehicle Type", root.text)
        self.assertIn("Try Sandbox Mode", root.text)
        for gone in (
            "Fare Split",
            "UPI QR",
            "Ride Apps",
            "Back to Campus",
            "Own Car",
            "split.js",
            "26150014",
            "Private Beacon",
            "Allow 1 en-route stop",
            "My Stored Data",
            "More options",
        ):
            self.assertNotIn(gone, root.text, gone)

        sw = client.get("/sw.js")
        self.assertEqual(sw.status_code, 200)
        self.assertEqual(sw.headers.get("service-worker-allowed"), "/")
        self.assertIn("ridesync-shell-v18", sw.text)
        self.assertIn("addEventListener('push'", sw.text)
        self.assertIn("notificationclick", sw.text)
        self.assertIn("helpers.js", sw.text)
        self.assertIn("demo.js", sw.text)

        manifest = client.get("/manifest.webmanifest")
        self.assertEqual(manifest.status_code, 200)
        self.assertNotIn("#ff6b4a", manifest.text)

        for asset in (
            "/manifest.webmanifest",
            "/static/css/app.css",
            "/static/js/api.js",
            "/static/js/demo.js",
            "/static/js/helpers.js",
            "/static/js/app.js",
            "/static/icons/icon.svg",
            "/static/icons/icon-192.png",
            "/static/icons/icon-512.png",
        ):
            self.assertEqual(client.get(asset).status_code, 200, asset)

    def test_legacy_db_migration_drops_mode_and_room_direction(self) -> None:
        """Existing pre-refactor SQLite DBs with `rides.mode NOT NULL` and `ride_rooms.direction NOT NULL`
        must auto-migrate cleanly so POST /api/rides and room creation never 500."""
        import sqlite3

        legacy_path = self.tmpdir / "legacy.db"
        conn = sqlite3.connect(str(legacy_path))
        conn.executescript(
            """
            CREATE TABLE anon_users (
                id TEXT PRIMARY KEY,
                subject_hmac TEXT UNIQUE NOT NULL,
                campus TEXT NOT NULL,
                alias TEXT NOT NULL,
                completed_rides INTEGER NOT NULL DEFAULT 0,
                spam_strikes INTEGER NOT NULL DEFAULT 0,
                cooldown_until TEXT,
                spot_switches_1h INTEGER NOT NULL DEFAULT 0,
                spot_switch_window_start TEXT,
                switch_cooldown_until TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE rides (
                id TEXT PRIMARY KEY,
                creator_id TEXT NOT NULL,
                visibility TEXT NOT NULL,
                direction TEXT NOT NULL,
                spot_code TEXT NOT NULL,
                corridor TEXT NOT NULL,
                allow_enroute INTEGER NOT NULL DEFAULT 0,
                pickup_zone TEXT NOT NULL,
                mode TEXT NOT NULL CHECK(mode IN ('CAB_SPLIT', 'COMMUTE')),
                party_size INTEGER NOT NULL DEFAULT 1,
                total_seats INTEGER NOT NULL DEFAULT 4,
                seats_taken INTEGER NOT NULL DEFAULT 1,
                gender_pref TEXT NOT NULL DEFAULT 'ANY',
                luggage_size TEXT NOT NULL DEFAULT 'SMALL',
                timing_flex TEXT NOT NULL DEFAULT 'FLEXIBLE',
                is_sprint_now INTEGER NOT NULL DEFAULT 0,
                round_trip_return TEXT,
                note TEXT NOT NULL DEFAULT '',
                window_start TEXT NOT NULL,
                window_end TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                room_id TEXT,
                last_heartbeat_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE TABLE ride_rooms (
                id TEXT PRIMARY KEY,
                primary_ride_id TEXT NOT NULL,
                spot_code TEXT NOT NULL,
                direction TEXT NOT NULL,
                pickup_zone TEXT NOT NULL,
                handshake_code TEXT NOT NULL,
                handshake_color TEXT NOT NULL,
                cab_plate TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'OPEN',
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            """
        )
        conn.commit()
        conn.close()

        legacy_app = create_app(db_path=legacy_path, purge_interval_seconds=0)
        ws, we = self._window(90, 30)
        a = TestClient(legacy_app)
        b = TestClient(legacy_app)
        for c, em in ((a, "leg_a@snuchennai.edu.in"), (b, "leg_b@ssn.edu.in")):
            self.assertEqual(c.post("/api/auth/dev-login", json={"email": em}).status_code, 200)
            self.assertEqual(
                c.post("/api/auth/verify-location", json={"lat": 12.752, "lng": 80.1973, "accuracy": 20}).status_code,
                200,
            )

        r = a.post("/api/rides", json={"visibility": "PUBLIC_BOARD", "spot_code": "AIRPORT", "window_start": ws, "window_end": we})
        self.assertEqual(r.status_code, 201, r.text)
        ride_id = r.json()["ride"]["id"]
        req_id = b.post(f"/api/rides/{ride_id}/request", json={}).json()["request"]["id"]
        acc = a.post(f"/api/requests/{req_id}/respond", json={"action": "ACCEPT"})
        self.assertEqual(acc.status_code, 200, acc.text)

    # ------------------------------------------------------------------
    # 10. v2: SNUC Email Regex, Phone Privacy, Anti-Impersonation & Cloud Save
    # ------------------------------------------------------------------

    def test_v2_snuc_regex_login_anti_impersonation_and_phone_privacy(self) -> None:
        a = TestClient(self.app)
        b = TestClient(self.app)
        c = TestClient(self.app)

        # Invalid email formats rejected
        for bad_email in (
            "sivasujay@snuchennai.edu.in",        # missing 8 digits
            "sivasujay1234567@snuchennai.edu.in", # only 7 digits
            "sivasujay123456789@snuchennai.edu.in", # 9 digits
            "26150014@snuchennai.edu.in",         # missing name prefix
            "sivasujay26150014@gmail.com",        # wrong domain
            "sivasujay26150014@ssn.edu.in",       # non-SNUC domain
        ):
            r = a.post("/api/auth/login", json={"email": bad_email, "phone": "9876543210"})
            self.assertEqual(r.status_code, 400, bad_email)

        # Invalid phone rejected
        self.assertEqual(
            a.post("/api/auth/login", json={"email": "siva26150014@snuchennai.edu.in", "phone": "12345"}).status_code,
            400,
        )

        # Valid SNUC regex + 10-digit phone succeeds (and email is never stored in DB)
        login_a = a.post(
            "/api/auth/login",
            json={"email": "siva.sujay26150014@snuchennai.edu.in", "phone": "9876543210", "alias": "Siva"},
        )
        self.assertEqual(login_a.status_code, 200, login_a.text)
        self.assertEqual(login_a.json()["user"]["phone_number"], "+919876543210")

        # Anti-impersonation: same email with different phone -> 403
        impostor = TestClient(self.app)
        imp_res = impostor.post(
            "/api/auth/login",
            json={"email": "siva.sujay26150014@snuchennai.edu.in", "phone": "9123456789"},
        )
        self.assertEqual(imp_res.status_code, 403)
        self.assertNotIn("9876543210", imp_res.text)

        # Returning login with matching phone -> 200
        self.assertEqual(
            impostor.post(
                "/api/auth/login",
                json={"email": "siva.sujay26150014@snuchennai.edu.in", "phone": "+91 98765-43210"},
            ).status_code,
            200,
        )

        # Sign in B and verify campus geofence for both A and B
        self.assertEqual(
            b.post(
                "/api/auth/login",
                json={"email": "priya26150099@snuchennai.edu.in", "phone": "9888877777", "alias": "Priya"},
            ).status_code,
            200,
        )
        for cli in (a, b):
            self.assertEqual(
                cli.post("/api/auth/verify-location", json={"lat": 12.752, "lng": 80.1973, "accuracy": 25}).status_code,
                200,
            )

        # A posts a public ride — phone number MUST NOT appear on Public Board or Radar
        ws, we = self._window(60, 30)
        ride_id = a.post(
            "/api/rides",
            json={"visibility": "PUBLIC_BOARD", "spot_code": "AIRPORT", "window_start": ws, "window_end": we},
        ).json()["ride"]["id"]

        pub = b.get("/api/rides/public").text
        self.assertNotIn("9876543210", pub)

        # B requests seat -> still not in B's Radar
        req_id = b.post(f"/api/rides/{ride_id}/request", json={}).json()["request"]["id"]
        self.assertNotIn("9876543210", b.get("/api/rides/mine").text)

        # A accepts -> Ride Room exposes phone numbers to accepted co-riders ONLY
        self.assertEqual(a.post(f"/api/requests/{req_id}/respond", json={"action": "ACCEPT"}).status_code, 200)
        room_b = b.get("/api/rooms/active").json()["room"]
        member_phones = {m["alias"]: m["phone_number"] for m in room_b["members"]}
        self.assertEqual(member_phones.get("Siva"), "+919876543210")
        self.assertEqual(member_phones.get("Priya"), "+919888877777")

        # Raw email still never persisted in SQLite
        with self.db.connection() as conn:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        raw_bytes = self.db_path.read_bytes()
        self.assertNotIn(b"siva.sujay26150014@snuchennai.edu.in", raw_bytes)

        # Cloud state & action log saved and retrievable
        self.assertEqual(b.patch("/api/me/state", json={"last_active_tab": "room"}).status_code, 200)
        self.assertEqual(b.get("/api/me").json()["user"]["last_active_tab"], "room")
        act = b.get("/api/me/activity").json()
        self.assertEqual(act["current_status"], "IN_RIDE_ROOM")
        action_types = {item["action_type"] for item in act["actions"]}
        self.assertIn("SIGN_IN", action_types)
        self.assertIn("GEOFENCE_VERIFIED", action_types)
        self.assertIn("JOINED_ROOM", action_types)

        # Update phone works
        upd = b.patch("/api/me/phone", json={"phone": "9777766666"})
        self.assertEqual(upd.status_code, 200)
        self.assertEqual(upd.json()["user"]["phone_number"], "+919777766666")

        # Dual-hash anti-spam: put Siva's phone in cooldown -> new roll number with same phone is blocked
        future_cd = (datetime.now(timezone.utc) + timedelta(hours=12)).isoformat()
        with self.db.connection() as conn:
            conn.execute("UPDATE anon_users SET cooldown_until = ? WHERE alias = 'Siva'", (future_cd,))
        self.assertEqual(
            c.post(
                "/api/auth/login",
                json={"email": "other26150123@snuchennai.edu.in", "phone": "9876543210"},
            ).status_code,
            200,
        )
        self.assertEqual(
            c.post("/api/auth/verify-location", json={"lat": 12.752, "lng": 80.1973, "accuracy": 25}).status_code,
            200,
        )
        blocked = c.post(
            "/api/rides",
            json={"visibility": "PUBLIC_BOARD", "spot_code": "AIRPORT", "window_start": ws, "window_end": we},
        )
        self.assertEqual(blocked.status_code, 429)

        # DELETE /api/me wipes user, phone, and user_actions
        b_id = b.get("/api/me").json()["user"]["id"]
        self.assertEqual(b.delete("/api/me").status_code, 200)
        with self.db.connection() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM user_actions WHERE user_id = ?", (b_id,)).fetchone()[0], 0)

        # Simplified Post API: plain destination + single ride_time defaults to PUBLIC_BOARD
        d = TestClient(self.app)
        self.assertEqual(
            d.post("/api/auth/login", json={"email": "arjun11223344@snuchennai.edu.in", "phone": "9666655555"}).status_code,
            200,
        )
        self.assertEqual(
            d.post("/api/auth/verify-location", json={"lat": 12.752, "lng": 80.1973, "accuracy": 25}).status_code,
            200,
        )
        simple_post = d.post(
            "/api/rides",
            json={"destination": "Tambaram Station", "ride_time": ws, "vehicle_type": "TAXI", "gender_pref": "WOMEN_ONLY"},
        )
        self.assertEqual(simple_post.status_code, 201, simple_post.text)
        created_ride = simple_post.json()["ride"]
        self.assertEqual(created_ride["visibility"], "PUBLIC_BOARD")
        self.assertEqual(created_ride["spot_short"], "Tambaram Station")
        self.assertEqual(created_ride["preferred_app"], "TAXI")
        self.assertEqual(created_ride["gender_pref"], "WOMEN_ONLY")

        # Phone-only login works when REQUIRE_SNUC_EMAIL is False
        e = TestClient(self.app)
        phone_only = e.post("/api/auth/login", json={"phone": "9555544444", "alias": "PhoneUser"})
        self.assertEqual(phone_only.status_code, 200, phone_only.text)
        self.assertEqual(phone_only.json()["user"]["alias"], "PhoneUser")

    # ------------------------------------------------------------------
    # 11. Localhost-Only Admin Panel (Overview, Announcement, Backup, Moderation)
    # ------------------------------------------------------------------

    def test_admin_panel_overview_announcement_and_backup(self) -> None:
        from app.admin_server import create_admin_app

        admin_client = TestClient(create_admin_app(db_path=self.db_path))
        self.assertEqual(admin_client.get("/").status_code, 200)

        # Broadcast announcement shows up in main app /api/auth/config
        ann_res = admin_client.post("/admin/api/announcement", json={"announcement": "Heavy rain at Main Gate!"})
        self.assertEqual(ann_res.status_code, 200)
        cfg = TestClient(self.app).get("/api/auth/config").json()
        self.assertEqual(cfg["announcement"], "Heavy rain at Main Gate!")

        # Overview returns live stats
        ov = admin_client.get("/admin/api/overview").json()
        self.assertIn("stats", ov)
        self.assertEqual(ov["announcement"], "Heavy rain at Main Gate!")

        # Backup downloads a real SQLite 3 database binary
        bk = admin_client.get("/admin/api/backup")
        self.assertEqual(bk.status_code, 200)
        self.assertTrue(bk.content.startswith(b"SQLite format 3\x00"))

    # ------------------------------------------------------------------
    # 12. v4: 4-Digit Passcode, Lockout, Resets, >24h Rides & Pre-Join DM Mutual Confirm
    # ------------------------------------------------------------------

    def test_v4_passcode_lockout_resets_future_rides_and_prejoin_dm(self) -> None:
        from app.admin_server import create_admin_app

        auth.reset_passcode_rate_limits()
        host = TestClient(self.app)
        guest = TestClient(self.app)
        admin_client = TestClient(create_admin_app(db_path=self.db_path))

        # 1. Smart phone check -> new phone needs passcode setup
        chk1 = host.post("/api/auth/check-phone", json={"phone": "9444411111"}).json()
        self.assertFalse(chk1["exists"])
        self.assertTrue(chk1["needs_passcode_setup"])

        # Bad passcode rejected
        self.assertEqual(
            host.post("/api/auth/login", json={"phone": "9444411111", "alias": "HostV4", "passcode": "12"}).status_code,
            400,
        )

        # Register with 4-digit passcode
        self.assertEqual(
            host.post("/api/auth/login", json={"phone": "9444411111", "alias": "HostV4", "passcode": "4321"}).status_code,
            200,
        )
        chk2 = host.post("/api/auth/check-phone", json={"phone": "9444411111"}).json()
        self.assertTrue(chk2["exists"])
        self.assertFalse(chk2["needs_passcode_setup"])

        # 5 wrong attempts trigger 429 brute-force lockout
        attacker = TestClient(self.app)
        for _ in range(config.PASSCODE_MAX_ATTEMPTS):
            self.assertEqual(
                attacker.post("/api/auth/login", json={"phone": "9444411111", "passcode": "0000"}).status_code,
                401,
            )
        self.assertEqual(
            attacker.post("/api/auth/login", json={"phone": "9444411111", "passcode": "4321"}).status_code,
            429,
        )

        # Forgot passcode -> Admin Reset Request -> Admin generates Temp PIN -> unlocks & logs in
        fr = attacker.post("/api/auth/forgot-request", json={"phone": "9444411111", "note": "Forgot PIN"}).json()
        self.assertTrue(fr["ok"])
        ov = admin_client.get("/admin/api/overview").json()
        self.assertEqual(len(ov["reset_requests"]), 1)
        rst_id = ov["reset_requests"][0]["id"]
        temp_pin = admin_client.post(f"/admin/api/resets/{rst_id}/temp-pin").json()["temp_pin"]
        self.assertEqual(len(temp_pin), 4)
        self.assertEqual(
            host.post("/api/auth/login", json={"phone": "9444411111", "passcode": temp_pin}).status_code,
            200,
        )

        # Guest signs in with 4-digit passcode; both verify campus geofence
        self.assertEqual(
            guest.post("/api/auth/login", json={"phone": "9444422222", "alias": "GuestV4", "passcode": "9876"}).status_code,
            200,
        )
        for c in (host, guest):
            self.assertEqual(
                c.post("/api/auth/verify-location", json={"lat": 12.752, "lng": 80.1973, "accuracy": 25}).status_code,
                200,
            )

        # 2. Future ride beyond 24h (5 days ahead) succeeds; past ride fails
        future_start = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
        past_start = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
        self.assertEqual(
            host.post("/api/rides", json={"destination": "Airport", "ride_time": past_start}).status_code,
            400,
        )
        fut = host.post("/api/rides", json={"destination": "Airport", "ride_time": future_start, "vehicle_type": "TAXI"})
        self.assertEqual(fut.status_code, 201, fut.text)
        ride_id = fut.json()["ride"]["id"]

        # 3. Pre-Join 1-on-1 DM Negotiation (zero phone numbers shared) + 2-sided Mutual Confirm
        req_id = guest.post(f"/api/rides/{ride_id}/request", json={}).json()["request"]["id"]
        dm_guest = guest.get(f"/api/requests/{req_id}/dm")
        self.assertEqual(dm_guest.status_code, 200)
        self.assertNotIn("9444411111", dm_guest.text)

        # Phone numbers blocked inside Pre-Join DM chat
        self.assertEqual(
            guest.post(f"/api/requests/{req_id}/dm", json={"body": "Call me at 9444422222"}).status_code,
            400,
        )
        self.assertEqual(
            guest.post(f"/api/requests/{req_id}/dm", json={"body": "Does 6 PM split work?"}).status_code,
            201,
        )
        self.assertEqual(
            host.post(f"/api/requests/{req_id}/dm", json={"body": "Yes, works for me!"}).status_code,
            201,
        )

        # Only guest confirms -> WAITING_OTHER, NOT in Ride Group yet
        c1 = guest.post(f"/api/requests/{req_id}/confirm").json()
        self.assertEqual(c1["status"], "WAITING_OTHER")
        self.assertIsNone(c1["room_id"])
        self.assertIsNone(guest.get("/api/rooms/active").json()["room"])

        # Host confirms -> BOTH confirmed -> Ride Group created & phone numbers unlocked!
        c2 = host.post(f"/api/requests/{req_id}/confirm").json()
        self.assertEqual(c2["status"], "ACCEPTED")
        self.assertIsNotNone(c2["room_id"])
        room = guest.get("/api/rooms/active").json()["room"]
        phones = {m["alias"]: m["phone_number"] for m in room["members"]}
        self.assertEqual(phones["HostV4"], "+919444411111")

        # 4. Self-reset account data wipes user so they can register fresh with a new passcode
        self.assertEqual(guest.post("/api/auth/forgot-reset", json={"phone": "9444422222"}).status_code, 200)
        chk_after = guest.post("/api/auth/check-phone", json={"phone": "9444422222"}).json()
        self.assertFalse(chk_after["exists"])
        self.assertEqual(
            guest.post("/api/auth/login", json={"phone": "9444422222", "alias": "GuestFresh", "passcode": "1111"}).status_code,
            200,
        )

    def test_web_push_subscription_lifecycle_and_vapid_keys(self) -> None:
        from app import push

        pub, priv = push.generate_vapid_keys()
        self.assertTrue(len(pub) > 40 and len(priv) > 30)

        a = TestClient(self.app)
        b = TestClient(self.app)
        self.assertEqual(a.post("/api/auth/login", json={"phone": "9333311111", "alias": "PushA", "passcode": "1234"}).status_code, 200)
        self.assertEqual(b.post("/api/auth/login", json={"phone": "9333322222", "alias": "PushB", "passcode": "1234"}).status_code, 200)

        # Public key endpoint works
        pk = a.get("/api/push/public-key")
        self.assertEqual(pk.status_code, 200)
        self.assertIn("enabled", pk.json())

        # Invalid http endpoint rejected
        self.assertEqual(
            a.post("/api/push/subscribe", json={"endpoint": "http://insecure.example/sub", "keys": {"p256dh": "a", "auth": "b"}}).status_code,
            400,
        )

        # Valid subscription saved & reassigned cleanly on shared device
        sub = {"endpoint": "https://fcm.googleapis.com/fcm/send/demo-endpoint-1", "keys": {"p256dh": "key_p256dh", "auth": "key_auth"}}
        self.assertEqual(a.post("/api/push/subscribe", json=sub).status_code, 201)
        self.assertEqual(b.post("/api/push/subscribe", json=sub).status_code, 201)
        b_id = b.get("/api/me").json()["user"]["id"]
        with self.db.connection() as conn:
            rows = conn.execute("SELECT user_id FROM push_subscriptions WHERE endpoint = ?", (sub["endpoint"],)).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["user_id"], b_id)

        # DELETE /api/push/subscribe removes subscription
        self.assertEqual(b.request("DELETE", "/api/push/subscribe", json={"endpoint": sub["endpoint"]}).status_code, 200)
        with self.db.connection() as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM push_subscriptions").fetchone()[0]
        self.assertEqual(cnt, 0)

        # DELETE /api/me cascades subscriptions
        self.assertEqual(a.post("/api/push/subscribe", json=sub).status_code, 201)
        self.assertEqual(a.delete("/api/me").status_code, 200)
        with self.db.connection() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM push_subscriptions").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
