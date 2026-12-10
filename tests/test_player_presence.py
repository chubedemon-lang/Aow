"""Synthetic player presence invariants, independent of APK transport."""
import unittest
from server.session_state import Session, SessionTransitionError
from server.player_presence import PresenceRegistry, PresenceError


class PresenceTests(unittest.TestCase):
    def setUp(self):
        self.registry = PresenceRegistry()
        self.s = Session("s1")
        self.s.authenticate("p1")

    def test_bind_enter_leave_release(self):
        self.registry.bind(self.s)
        self.s.enter_world()
        presence = self.registry.enter_map(self.s, "map-1")
        self.assertEqual(presence.map_id, "map-1")
        self.assertEqual(self.registry.get("p1").session_id, "s1")
        self.registry.leave_map(self.s)
        self.s.leave_world()
        self.registry.release(self.s)
        self.s.close()
        self.assertIsNone(self.registry.get("p1"))

    def test_get_rejects_hostile_string_subclass_before_hashing(self):
        class HostilePlayerId(str):
            def __len__(self):
                raise AssertionError("custom __len__ must not run")

            def __hash__(self):
                raise AssertionError("custom __hash__ must not run")

        self.registry.bind(self.s)
        self.assertIsNone(self.registry.get(HostilePlayerId("p1")))
        self.assertEqual(self.registry.get("p1").session_id, "s1")

    def test_get_rejects_invalid_player_id_without_mutation(self):
        self.registry.bind(self.s)
        for invalid in ("", "x" * 129, None, 7):
            with self.subTest(invalid=repr(invalid)):
                self.assertIsNone(self.registry.get(invalid))
        self.assertEqual(self.registry.get("p1").session_id, "s1")

    def test_bind_rejects_session_subclass_before_attribute_access(self):
        class HostileSession(Session):
            def __getattribute__(self, name):
                raise AssertionError("subclass attribute hook must not run")

        hostile = object.__new__(HostileSession)
        with self.assertRaises(TypeError):
            self.registry.bind(hostile)
        self.assertIsNone(self.registry.get("p1"))

    def test_registry_operations_reject_session_subclass_before_attribute_access(self):
        class HostileSession(Session):
            def __getattribute__(self, name):
                raise AssertionError("subclass attribute hook must not run")

        hostile = object.__new__(HostileSession)
        for operation in (
            self.registry.release,
            self.registry.disconnect,
            self.registry.leave_map,
        ):
            with self.subTest(operation=operation.__name__):
                with self.assertRaises(TypeError):
                    operation(hostile)
        self.assertIsNone(self.registry.get("p1"))

    def test_unauthenticated_cannot_bind(self):
        with self.assertRaises(SessionTransitionError):
            self.registry.bind(Session("anonymous"))

    def test_duplicate_player_cannot_bind(self):
        self.registry.bind(self.s)
        second = Session("s2")
        second.authenticate("p1")
        with self.assertRaises(PresenceError):
            self.registry.bind(second)
        self.assertEqual(self.registry.get("p1").session_id, "s1")

    def test_duplicate_session_cannot_bind(self):
        self.registry.bind(self.s)
        with self.assertRaises(PresenceError):
            self.registry.bind(self.s)

    def test_map_requires_world(self):
        self.registry.bind(self.s)
        with self.assertRaises(SessionTransitionError):
            self.registry.enter_map(self.s, "map")

    def test_map_reentry_requires_leave(self):
        self.registry.bind(self.s)
        self.s.enter_world()
        self.registry.enter_map(self.s, "one")
        with self.assertRaises(PresenceError):
            self.registry.enter_map(self.s, "two")
        self.assertEqual(self.registry.get("p1").map_id, "one")

    def test_invalid_map_does_not_mutate(self):
        self.registry.bind(self.s)
        self.s.enter_world()
        for invalid in ("", "x" * 129, None, 7):
            with self.subTest(invalid=repr(invalid)):
                with self.assertRaises(ValueError):
                    self.registry.enter_map(self.s, invalid)
        self.assertIsNone(self.registry.get("p1").map_id)

    def test_string_subclass_map_id_rejected_without_len_hook(self):
        self.registry.bind(self.s)
        self.s.enter_world()

        class HostileMapId(str):
            def __len__(self):
                raise AssertionError("custom __len__ must not run")

        with self.assertRaises(ValueError):
            self.registry.enter_map(self.s, HostileMapId("map-evil"))
        self.assertIsNone(self.registry.get("p1").map_id)

    def test_other_session_cannot_modify_presence(self):
        self.registry.bind(self.s)
        impostor = Session("s2")
        impostor.authenticate("p1")
        impostor.enter_world()
        with self.assertRaises(PresenceError):
            self.registry.enter_map(impostor, "map")
        with self.assertRaises(PresenceError):
            self.registry.release(impostor)

    def test_release_requires_bound_session(self):
        with self.assertRaises(PresenceError):
            self.registry.release(self.s)
        self.registry.bind(self.s)
        self.registry.release(self.s)
        with self.assertRaises(PresenceError):
            self.registry.release(self.s)

    def test_release_after_close_clears_in_map_presence(self):
        self.registry.bind(self.s)
        self.s.enter_world()
        self.registry.enter_map(self.s, "synthetic-map")
        self.s.close()

        self.registry.release(self.s)

        self.assertIsNone(self.registry.get("p1"))
        with self.assertRaises(PresenceError):
            self.registry.release(self.s)

    def test_session_with_copied_ids_cannot_release_presence(self):
        self.registry.bind(self.s)
        impostor = Session("s1")
        impostor.authenticate("p1")

        with self.assertRaises(PresenceError):
            self.registry.release(impostor)

        self.assertEqual(self.registry.get("p1").session_id, "s1")

    def test_stale_session_cannot_release_reconnected_player(self):
        self.registry.bind(self.s)
        self.s.enter_world()
        self.registry.enter_map(self.s, "old-map")
        self.s.close()
        self.registry.release(self.s)

        replacement = Session("s1")
        replacement.authenticate("p1")
        self.registry.bind(replacement)
        replacement.enter_world()
        self.registry.enter_map(replacement, "new-map")

        with self.assertRaises(PresenceError):
            self.registry.release(self.s)
        with self.assertRaises(PresenceError):
            self.registry.enter_map(self.s, "stale-map")

        current = self.registry.get("p1")
        self.assertEqual(current.session_id, "s1")
        self.assertEqual(current.map_id, "new-map")

    def test_disconnect_atomically_closes_and_removes_in_map_presence(self):
        self.registry.bind(self.s)
        self.s.enter_world()
        self.registry.enter_map(self.s, "synthetic-map")

        self.registry.disconnect(self.s)

        self.assertIsNone(self.registry.get("p1"))
        self.assertIsNone(self.s.player_id)
        self.assertEqual(self.s.state.value, "closed")
        with self.assertRaises(PresenceError):
            self.registry.disconnect(self.s)

    def test_stale_session_cannot_disconnect_replacement(self):
        self.registry.bind(self.s)
        self.s.enter_world()
        self.registry.enter_map(self.s, "old-map")
        self.s.close()
        self.registry.release(self.s)

        replacement = Session("s1")
        replacement.authenticate("p1")
        self.registry.bind(replacement)
        replacement.enter_world()
        self.registry.enter_map(replacement, "new-map")

        with self.assertRaises(PresenceError):
            self.registry.disconnect(self.s)

        self.assertEqual(replacement.state.value, "in_world")
        self.assertEqual(self.registry.get("p1").map_id, "new-map")


    def test_concurrent_disconnect_has_one_winner_and_no_orphan(self):
        from threading import Barrier, Thread

        self.registry.bind(self.s)
        self.s.enter_world()
        self.registry.enter_map(self.s, "concurrent-map")
        barrier = Barrier(3)
        outcomes = []

        def disconnect():
            barrier.wait()
            try:
                self.registry.disconnect(self.s)
                outcomes.append("disconnected")
            except PresenceError:
                outcomes.append("already-removed")

        workers = [Thread(target=disconnect) for _ in range(2)]
        for worker in workers:
            worker.start()
        barrier.wait()
        for worker in workers:
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive(), "disconnect worker did not finish")

        self.assertCountEqual(outcomes, ["disconnected", "already-removed"])
        self.assertIsNone(self.registry.get("p1"))
        self.assertEqual(self.s.state.value, "closed")


    def test_enter_map_rejects_session_subclass_before_attribute_access(self):
        class HostileSession(Session):
            def __getattribute__(self, name):
                raise AssertionError("subclass attribute hook must not run")

        hostile = object.__new__(HostileSession)
        with self.assertRaises(TypeError):
            self.registry.enter_map(hostile, "valid-synthetic-map")
        self.assertIsNone(self.registry.get("p1"))


if __name__ == "__main__":
    unittest.main()
