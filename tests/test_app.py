from io import BytesIO
from contextlib import closing
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app, socketio
from PIL import Image


PASSWORD = "StrongPass123!"


class ChatWaveTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = str(Path(self.temp_dir.name) / "test.sqlite3")
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret",
                "DATABASE": self.database,
                "RATELIMIT_ENABLED": False,
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def csrf_token(self, client):
        with client.session_transaction() as session:
            return session["csrf_token"]

    def register(self, client, username, display_name):
        client.get("/register")
        return client.post(
            "/register",
            data={
                "csrf_token": self.csrf_token(client),
                "username": username,
                "display_name": display_name,
                "password": PASSWORD,
            },
            follow_redirects=False,
        )

    def user_id(self, username):
        with closing(sqlite3.connect(self.database)) as connection:
            row = connection.execute(
                "SELECT id FROM users WHERE username = ?", (username,)
            ).fetchone()
        return row[0]

    def test_registration_needs_only_username_and_password(self):
        response = self.register(self.client, "first_user", "First User")
        self.assertEqual(response.status_code, 302)
        with closing(sqlite3.connect(self.database)) as connection:
            columns = {
                row[1] for row in connection.execute("PRAGMA table_info(users)")
            }
            password_hash = connection.execute(
                "SELECT password_hash FROM users WHERE username = ?",
                ("first_user",),
            ).fetchone()[0]
        self.assertNotIn("email", columns)
        self.assertNotIn("phone", columns)
        self.assertNotEqual(password_hash, PASSWORD)
        self.assertTrue(password_hash.startswith("pbkdf2:sha256:600000$"))

    def test_registration_shows_field_errors_for_invalid_values(self):
        self.client.get("/register")
        response = self.client.post(
            "/register",
            data={
                "csrf_token": self.csrf_token(self.client),
                "username": "bad username",
                "display_name": "",
                "password": "short",
            },
        )
        page = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "اسم المستخدم يجب أن يتكون من 3 إلى 24 حرفاً أو رقماً أو _.",
            page,
        )
        self.assertIn("أدخل اسم العرض.", page)
        self.assertIn(
            "password must be 12+ chars with uppercase, lowercase, number, symbol",
            page,
        )

    def test_csrf_is_required_for_state_changes(self):
        response = self.client.post(
            "/register",
            data={
                "username": "first_user",
                "display_name": "First User",
                "password": PASSWORD,
            },
        )
        self.assertEqual(response.status_code, 400)

    def test_login_and_profile_update(self):
        self.register(self.client, "first_user", "First User")
        logout = self.client.post(
            "/logout", data={"csrf_token": self.csrf_token(self.client)}
        )
        self.assertEqual(logout.status_code, 302)

        self.client.get("/login")
        response = self.client.post(
            "/login",
            data={
                "csrf_token": self.csrf_token(self.client),
                "username": "first_user",
                "password": PASSWORD,
            },
        )
        self.assertEqual(response.status_code, 302)
        response = self.client.post(
            "/profile",
            data={
                "csrf_token": self.csrf_token(self.client),
                "display_name": "Updated Name",
                "about": "A short bio",
            },
        )
        self.assertEqual(response.status_code, 302)
        with closing(sqlite3.connect(self.database)) as connection:
            profile = connection.execute(
                "SELECT display_name, about FROM users WHERE username = ?",
                ("first_user",),
            ).fetchone()
        self.assertEqual(profile, ("Updated Name", "A short bio"))

    def test_settings_avatar_privacy_and_status(self):
        response = self.register(self.client, "first_user", "First User")
        self.assertEqual(response.status_code, 302)
        avatar_stream = BytesIO()
        Image.new("RGB", (40, 30), "green").save(avatar_stream, format="PNG")
        avatar_stream.seek(0)
        response = self.client.post(
            "/settings",
            data={
                "csrf_token": self.csrf_token(self.client),
                "username": "first_user",
                "display_name": "First User",
                "about": "About me",
                "status_text": "Available",
                "avatar": (avatar_stream, "avatar.png"),
                "profile_visibility": "friends",
                "last_seen_visibility": "friends",
                "status_audience": "friends",
                "message_policy": "friends",
                "notifications_enabled": "on",
                "notification_sound": "on",
                "desktop_notifications": "on",
                "notification_preview": "on",
                "wallpaper": "plain",
                "font_size": "18",
                "theme": "dark",
                "auto_download": "wifi",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get("/settings").status_code, 200)
        avatar_response = self.client.get("/avatar/1")
        self.assertEqual(avatar_response.status_code, 200)
        avatar_response.close()
        with closing(sqlite3.connect(self.database)) as connection:
            settings = connection.execute(
                """SELECT profile_visibility, theme, wallpaper, font_size,
                          desktop_notifications
                   FROM user_settings WHERE user_id = 1"""
            ).fetchone()
            avatar_path = connection.execute(
                "SELECT avatar_path FROM users WHERE id = 1"
            ).fetchone()[0]
        self.assertEqual(settings, ("friends", "dark", "plain", 18, 1))
        self.assertTrue(avatar_path.endswith(".webp"))

        self.client.post(
            "/status",
            data={"csrf_token": self.csrf_token(self.client), "text": "My status"},
        )
        self.assertEqual(self.client.get("/status").status_code, 200)
        with closing(sqlite3.connect(self.database)) as connection:
            status_row = connection.execute(
                "SELECT id, expires_at FROM statuses WHERE user_id = 1"
            ).fetchone()
        self.assertIsNotNone(status_row)
        self.assertEqual(
            self.client.post(
                f"/status/{status_row[0]}/delete",
                data={"csrf_token": self.csrf_token(self.client)},
            ).status_code,
            302,
        )

    def test_public_message_policy_allows_contacting_without_friendship(self):
        sender = self.app.test_client()
        receiver = self.app.test_client()
        self.register(sender, "alice_1", "Alice")
        self.register(receiver, "bobby_2", "Bobby")
        receiver.post(
            "/settings",
            data={
                "csrf_token": self.csrf_token(receiver),
                "username": "bobby_2",
                "display_name": "Bobby",
                "about": "",
                "status_text": "",
                "profile_visibility": "everyone",
                "last_seen_visibility": "everyone",
                "status_audience": "friends",
                "message_policy": "everyone",
                "wallpaper": "default",
                "font_size": "16",
                "theme": "light",
                "auto_download": "wifi",
            },
        )
        response = sender.get(f"/start/{self.user_id('bobby_2')}")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/chat/", response.headers["Location"])
        self.assertEqual(sender.get(response.headers["Location"]).status_code, 200)

    def test_user_suggestions_match_prefix_and_respect_visibility(self):
        self.register(self.client, "first_user", "First User")
        other = self.app.test_client()
        self.register(other, "bobby_2", "Bobby")

        response = self.client.get("/users/suggest?q=bob")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            [item["username"] for item in response.json["results"]], ["bobby_2"]
        )
        self.assertEqual(self.client.get("/users/suggest?q=obby").json["results"], [])
        self.assertEqual(self.client.get("/users/suggest?q=%25").json["results"], [])

        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                """UPDATE user_settings SET profile_visibility = 'nobody'
                   WHERE user_id = ?""",
                (self.user_id("bobby_2"),),
            )
            connection.commit()
        self.assertEqual(self.client.get("/users/suggest?q=bob").json["results"], [])

    def test_media_upload_is_private_and_can_be_sent_in_realtime(self):
        sender = self.app.test_client()
        receiver = self.app.test_client()
        stranger = self.app.test_client()
        self.register(sender, "alice_1", "Alice")
        self.register(receiver, "bobby_2", "Bobby")
        self.register(stranger, "carol_3", "Carol")
        sender.post(
            f"/friends/request/{self.user_id('bobby_2')}",
            data={"csrf_token": self.csrf_token(sender)},
        )
        receiver.get("/friends/requests")
        receiver.post(
            f"/friends/respond/{self.user_id('alice_1')}",
            data={"csrf_token": self.csrf_token(receiver), "action": "accept"},
        )
        with closing(sqlite3.connect(self.database)) as connection:
            conversation_id = connection.execute(
                "SELECT id FROM conversations"
            ).fetchone()[0]

        image_buffer = BytesIO()
        Image.new("RGB", (24, 24), "blue").save(image_buffer, format="PNG")
        image_buffer.seek(0)
        response = sender.post(
            "/media/upload",
            data={
                "csrf_token": self.csrf_token(sender),
                "conversation_id": str(conversation_id),
                "file": (image_buffer, "shared.png"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        media_id = response.json["media_id"]
        downloaded = receiver.get(f"/media/{media_id}")
        self.assertEqual(downloaded.status_code, 200)
        self.assertTrue(downloaded.mimetype.startswith("image/"))
        downloaded.close()
        self.assertEqual(stranger.get(f"/media/{media_id}").status_code, 404)

        sender_socket = socketio.test_client(
            self.app,
            flask_test_client=sender,
            auth={"csrfToken": self.csrf_token(sender)},
        )
        receiver_socket = socketio.test_client(
            self.app,
            flask_test_client=receiver,
            auth={"csrfToken": self.csrf_token(receiver)},
        )
        result = sender_socket.emit(
            "message:send",
            {
                "conversation_id": conversation_id,
                "body": "",
                "media_id": media_id,
                "csrf_token": self.csrf_token(sender),
            },
            callback=True,
        )
        self.assertTrue(result["ok"])
        message_events = [
            event for event in receiver_socket.get_received()
            if event["name"] == "message:new"
        ]
        self.assertEqual(message_events[0]["args"][0]["media"]["name"], "shared.png")

        invalid = sender.post(
            "/media/upload",
            data={
                "csrf_token": self.csrf_token(sender),
                "conversation_id": str(conversation_id),
                "file": (BytesIO(b"<script>alert(1)</script>"), "malicious.html"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(invalid.status_code, 400)
        sender_socket.disconnect()
        receiver_socket.disconnect()

    def test_audio_webm_media_upload_uses_audio_content_type(self):
        sender = self.app.test_client()
        receiver = self.app.test_client()
        self.register(sender, "alice_1", "Alice")
        self.register(receiver, "bobby_2", "Bobby")
        receiver_id = self.user_id("bobby_2")
        sender_id = self.user_id("alice_1")
        sender.post(
            f"/friends/request/{receiver_id}",
            data={"csrf_token": self.csrf_token(sender)},
        )
        receiver.get("/friends/requests")
        receiver.post(
            f"/friends/respond/{sender_id}",
            data={"csrf_token": self.csrf_token(receiver), "action": "accept"},
        )
        with closing(sqlite3.connect(self.database)) as connection:
            conversation_id = connection.execute(
                "SELECT id FROM conversations"
            ).fetchone()[0]

        response = sender.post(
            "/media/upload",
            data={
                "csrf_token": self.csrf_token(sender),
                "conversation_id": str(conversation_id),
                "file": (BytesIO(b"\x1a\x45\xdf\xa3voice"), "voice.weba"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        media_id = response.get_json()["media_id"]
        with closing(sqlite3.connect(self.database)) as connection:
            media_type = connection.execute(
                "SELECT mime_type FROM media_files WHERE id = ?", (media_id,)
            ).fetchone()[0]
        self.assertEqual(media_type, "audio/webm")

    def test_group_roles_invite_mentions_and_realtime_messages(self):
        owner = self.app.test_client()
        member = self.app.test_client()
        invited = self.app.test_client()
        self.register(owner, "alice_1", "Alice")
        self.register(member, "bobby_2", "Bobby")
        self.register(invited, "carol_3", "Carol")
        owner.post(
            f"/friends/request/{self.user_id('bobby_2')}",
            data={"csrf_token": self.csrf_token(owner)},
        )
        member.get("/friends/requests")
        member.post(
            f"/friends/respond/{self.user_id('alice_1')}",
            data={"csrf_token": self.csrf_token(member), "action": "accept"},
        )
        response = owner.post(
            "/groups",
            data={
                "csrf_token": self.csrf_token(owner),
                "name": "Project Crew",
                "description": "A test group",
                "members": str(self.user_id("bobby_2")),
            },
        )
        self.assertEqual(response.status_code, 302)
        group_id = int(response.headers["Location"].rsplit("/", 1)[1])
        self.assertEqual(member.get(f"/groups/{group_id}").status_code, 200)

        with closing(sqlite3.connect(self.database)) as connection:
            invite_token = connection.execute(
                "SELECT invite_token FROM chat_groups WHERE id = ?", (group_id,)
            ).fetchone()[0]
        self.assertEqual(invited.get(f"/invite/{invite_token}").status_code, 200)
        joined = invited.post(
            f"/invite/{invite_token}",
            data={"csrf_token": self.csrf_token(invited)},
        )
        self.assertEqual(joined.status_code, 302)

        owner_socket = socketio.test_client(
            self.app,
            flask_test_client=owner,
            auth={"csrfToken": self.csrf_token(owner)},
        )
        member_socket = socketio.test_client(
            self.app,
            flask_test_client=member,
            auth={"csrfToken": self.csrf_token(member)},
        )
        result = owner_socket.emit(
            "group:message:send",
            {
                "group_id": group_id,
                "body": "Hello @bobby_2",
                "csrf_token": self.csrf_token(owner),
            },
            callback=True,
        )
        self.assertTrue(result["ok"])
        received = [
            event for event in member_socket.get_received()
            if event["name"] == "group:message:new"
        ]
        self.assertEqual(received[0]["args"][0]["body"], "Hello @bobby_2")
        with closing(sqlite3.connect(self.database)) as connection:
            notification = connection.execute(
                "SELECT kind FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT 1",
                (self.user_id("bobby_2"),),
            ).fetchone()
        self.assertEqual(notification[0], "group_mention")

        denied = member.post(
            f"/groups/{group_id}/settings",
            data={
                "csrf_token": self.csrf_token(member),
                "name": "Hijacked",
                "description": "",
            },
        )
        self.assertEqual(denied.status_code, 403)
        owner_socket.disconnect()
        member_socket.disconnect()

    def test_logout_all_devices_invalidates_other_sessions(self):
        first = self.app.test_client()
        second = self.app.test_client()
        self.register(first, "first_user", "First User")
        second.get("/login")
        second.post(
            "/login",
            data={
                "csrf_token": self.csrf_token(second),
                "username": "first_user",
                "password": PASSWORD,
            },
        )
        response = first.post(
            "/settings/logout-all",
            data={"csrf_token": self.csrf_token(first)},
        )
        self.assertEqual(response.status_code, 302)
        response = second.get("/settings")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_login_allows_fifty_attempts_per_minute(self):
        limited_database = str(Path(self.temp_dir.name) / "limited.sqlite3")
        limited_app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "rate-limit-test",
                "DATABASE": limited_database,
                "RATELIMIT_ENABLED": True,
            }
        )
        client = limited_app.test_client()
        client.environ_base["REMOTE_ADDR"] = "192.0.2.123"
        client.get("/login")
        token = self.csrf_token(client)
        statuses = [
            client.post(
                "/login",
                data={
                    "csrf_token": token,
                    "username": "unknown_user",
                    "password": "WrongPassword",
                },
            ).status_code
            for _ in range(51)
        ]
        self.assertEqual(statuses[:50], [200] * 50)
        self.assertEqual(statuses[50], 429)

    def test_private_chat_delivery_and_receipts(self):
        first = self.app.test_client()
        second = self.app.test_client()
        self.register(first, "alice_1", "Alice")
        self.register(second, "bobby_2", "Bobby")
        alice_id = self.user_id("alice_1")
        bobby_id = self.user_id("bobby_2")

        first.post(
            f"/friends/request/{bobby_id}",
            data={"csrf_token": self.csrf_token(first)},
        )
        second.get("/friends/requests")
        second.post(
            f"/friends/respond/{alice_id}",
            data={"csrf_token": self.csrf_token(second), "action": "accept"},
        )
        with closing(sqlite3.connect(self.database)) as connection:
            conversation_id = connection.execute(
                "SELECT id FROM conversations"
            ).fetchone()[0]

        alice_socket = socketio.test_client(
            self.app,
            flask_test_client=first,
            auth={"csrfToken": self.csrf_token(first)},
        )
        bobby_socket = socketio.test_client(
            self.app,
            flask_test_client=second,
            auth={"csrfToken": self.csrf_token(second)},
        )
        self.assertTrue(alice_socket.is_connected())
        self.assertTrue(bobby_socket.is_connected())
        result = alice_socket.emit(
            "message:send",
            {
                "conversation_id": conversation_id,
                "body": "Hello, Bobby!",
                "csrf_token": self.csrf_token(first),
            },
            callback=True,
        )
        self.assertTrue(result["ok"])
        self.assertEqual(
            bobby_socket.get_received()[0]["args"][0]["body"], "Hello, Bobby!"
        )
        alice_socket.get_received()

        delivered = bobby_socket.emit(
            "message:delivered",
            {
                "message_id": result["message"]["id"],
                "csrf_token": self.csrf_token(second),
            },
            callback=True,
        )
        self.assertTrue(delivered["ok"])
        status_events = alice_socket.get_received()
        self.assertTrue(any(event["name"] == "message:status" for event in status_events))

        first.post(
            f"/friends/block/{bobby_id}",
            data={"csrf_token": self.csrf_token(first)},
        )
        blocked_result = alice_socket.emit(
            "message:send",
            {
                "conversation_id": conversation_id,
                "body": "Blocked message",
                "csrf_token": self.csrf_token(first),
            },
            callback=True,
        )
        self.assertFalse(blocked_result["ok"])
        self.assertEqual(first.get(f"/chat/{conversation_id}").status_code, 403)

        alice_socket.disconnect()
        bobby_socket.disconnect()

    def test_http_message_fallback_persists_and_broadcasts(self):
        sender = self.app.test_client()
        receiver = self.app.test_client()
        self.register(sender, "alice_1", "Alice")
        self.register(receiver, "bobby_2", "Bobby")
        sender_id = self.user_id("alice_1")
        receiver_id = self.user_id("bobby_2")

        sender.post(
            f"/friends/request/{receiver_id}",
            data={"csrf_token": self.csrf_token(sender)},
        )
        receiver.get("/friends/requests")
        receiver.post(
            f"/friends/respond/{sender_id}",
            data={"csrf_token": self.csrf_token(receiver), "action": "accept"},
        )
        with closing(sqlite3.connect(self.database)) as connection:
            conversation_id = connection.execute(
                "SELECT id FROM conversations"
            ).fetchone()[0]

        receiver_socket = socketio.test_client(
            self.app,
            flask_test_client=receiver,
            auth={"csrfToken": self.csrf_token(receiver)},
        )
        response = sender.post(
            "/api/send_message",
            json={
                "conversation_id": conversation_id,
                "body": "Sent over HTTP",
                "csrf_token": self.csrf_token(sender),
            },
        )
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertTrue(result["ok"])
        self.assertEqual(result["message"]["body"], "Sent over HTTP")

        received = [
            event for event in receiver_socket.get_received()
            if event["name"] == "message:new"
        ]
        self.assertEqual(received[0]["args"][0]["body"], "Sent over HTTP")
        with closing(sqlite3.connect(self.database)) as connection:
            saved_message = connection.execute(
                "SELECT body FROM messages WHERE id = ?",
                (result["message"]["id"],),
            ).fetchone()
        self.assertEqual(saved_message[0], "Sent over HTTP")
        chat_page = sender.get(f"/chat/{conversation_id}").get_data(as_text=True)
        self.assertIn("Sent over HTTP", chat_page)
        receiver_socket.disconnect()

    def test_one_to_one_calls_signal_and_persist_history(self):
        caller = self.app.test_client()
        recipient = self.app.test_client()
        self.register(caller, "alice_1", "Alice")
        self.register(recipient, "bobby_2", "Bobby")
        caller_id = self.user_id("alice_1")
        recipient_id = self.user_id("bobby_2")
        caller.post(
            f"/friends/request/{recipient_id}",
            data={"csrf_token": self.csrf_token(caller)},
        )
        recipient.get("/friends/requests")
        recipient.post(
            f"/friends/respond/{caller_id}",
            data={"csrf_token": self.csrf_token(recipient), "action": "accept"},
        )
        with closing(sqlite3.connect(self.database)) as connection:
            conversation_id = connection.execute(
                "SELECT id FROM conversations"
            ).fetchone()[0]

        caller_socket = socketio.test_client(
            self.app,
            flask_test_client=caller,
            auth={"csrfToken": self.csrf_token(caller)},
        )
        recipient_socket = socketio.test_client(
            self.app,
            flask_test_client=recipient,
            auth={"csrfToken": self.csrf_token(recipient)},
        )
        started = caller_socket.emit(
            "call:start",
            {
                "conversation_id": conversation_id,
                "kind": "video",
                "csrf_token": self.csrf_token(caller),
            },
            callback=True,
        )
        self.assertTrue(started["ok"])
        incoming = [
            event for event in recipient_socket.get_received()
            if event["name"] == "call:incoming"
        ]
        self.assertEqual(incoming[0]["args"][0]["call_id"], started["call_id"])
        self.assertEqual(incoming[0]["args"][0]["conversation_id"], conversation_id)

        offer = {"type": "offer", "sdp": "test-sdp"}
        self.assertTrue(
            caller_socket.emit(
                "call:signal",
                {
                    "call_id": started["call_id"],
                    "signal": offer,
                    "csrf_token": self.csrf_token(caller),
                },
                callback=True,
            )["ok"]
        )
        signaled = [
            event for event in recipient_socket.get_received()
            if event["name"] == "call:signal"
        ]
        self.assertEqual(signaled[0]["args"][0]["signal"], offer)
        self.assertTrue(
            recipient_socket.emit(
                "call:answer",
                {"call_id": started["call_id"], "csrf_token": self.csrf_token(recipient)},
                callback=True,
            )["ok"]
        )
        self.assertTrue(
            caller_socket.emit(
                "call:end",
                {"call_id": started["call_id"], "csrf_token": self.csrf_token(caller)},
                callback=True,
            )["ok"]
        )

        with closing(sqlite3.connect(self.database)) as connection:
            status, duration = connection.execute(
                "SELECT status, duration_seconds FROM calls WHERE id = ?",
                (started["call_id"],),
            ).fetchone()
        self.assertEqual(status, "completed")
        self.assertGreaterEqual(duration, 0)
        self.assertEqual(caller.get("/calls").status_code, 200)
        self.assertEqual(recipient.get("/calls").status_code, 200)

        rejected = caller_socket.emit(
            "call:start",
            {
                "conversation_id": conversation_id,
                "kind": "audio",
                "csrf_token": self.csrf_token(caller),
            },
            callback=True,
        )
        self.assertTrue(rejected["ok"])
        self.assertTrue(
            recipient_socket.emit(
                "call:reject",
                {"call_id": rejected["call_id"], "csrf_token": self.csrf_token(recipient)},
                callback=True,
            )["ok"]
        )
        with closing(sqlite3.connect(self.database)) as connection:
            rejected_status = connection.execute(
                "SELECT status FROM calls WHERE id = ?", (rejected["call_id"],)
            ).fetchone()[0]
        self.assertEqual(rejected_status, "declined")

        missed = caller_socket.emit(
            "call:start",
            {
                "conversation_id": conversation_id,
                "kind": "audio",
                "csrf_token": self.csrf_token(caller),
            },
            callback=True,
        )
        self.assertTrue(
            caller_socket.emit(
                "call:missed",
                {"call_id": missed["call_id"], "csrf_token": self.csrf_token(caller)},
                callback=True,
            )["ok"]
        )
        with closing(sqlite3.connect(self.database)) as connection:
            missed_status = connection.execute(
                "SELECT status FROM calls WHERE id = ?", (missed["call_id"],)
            ).fetchone()[0]
        self.assertEqual(missed_status, "missed")

        interrupted = caller_socket.emit(
            "call:start",
            {
                "conversation_id": conversation_id,
                "kind": "audio",
                "csrf_token": self.csrf_token(caller),
            },
            callback=True,
        )
        self.assertTrue(
            recipient_socket.emit(
                "call:answer",
                {
                    "call_id": interrupted["call_id"],
                    "csrf_token": self.csrf_token(recipient),
                },
                callback=True,
            )["ok"]
        )
        caller_socket.disconnect()
        with closing(sqlite3.connect(self.database)) as connection:
            interrupted_status = connection.execute(
                "SELECT status FROM calls WHERE id = ?", (interrupted["call_id"],)
            ).fetchone()[0]
        self.assertEqual(interrupted_status, "completed")
        recipient_socket.disconnect()

    def test_user_cannot_send_to_non_friend(self):
        first = self.app.test_client()
        second = self.app.test_client()
        self.register(first, "alice_1", "Alice")
        self.register(second, "bobby_2", "Bobby")
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                "INSERT INTO conversations (user_low, user_high) VALUES (?, ?)",
                tuple(sorted((self.user_id("alice_1"), self.user_id("bobby_2")))),
            )
            conversation_id = connection.execute(
                "SELECT id FROM conversations"
            ).fetchone()[0]
            connection.commit()
        alice_socket = socketio.test_client(
            self.app,
            flask_test_client=first,
            auth={"csrfToken": self.csrf_token(first)},
        )
        result = alice_socket.emit(
            "message:send",
            {
                "conversation_id": conversation_id,
                "body": "Should not send",
                "csrf_token": self.csrf_token(first),
            },
            callback=True,
        )
        self.assertFalse(result["ok"])
        alice_socket.disconnect()


if __name__ == "__main__":
    unittest.main()
