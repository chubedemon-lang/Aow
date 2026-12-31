"""Synthetic, in-memory inventory domain model; NOT an AOW wire contract.

Mutations are serialized within one process. This is not durable storage or a
cross-process transaction.
"""
from dataclasses import dataclass
from threading import RLock


class InventoryError(ValueError):
    """Invalid inventory operation."""


@dataclass(frozen=True)
class ItemDefinition:
    item_id: str
    stack_limit: int

    def __post_init__(self):
        if type(self.item_id) is not str or not self.item_id.strip():
            raise InventoryError("item_id required")
        if type(self.stack_limit) is not int or self.stack_limit < 1:
            raise InventoryError("stack_limit must be positive integer")


class InventoryLedger:
    def __init__(self, catalog: dict[str, ItemDefinition], slot_limit: int):
        if type(slot_limit) is not int or slot_limit < 1:
            raise InventoryError("slot_limit must be positive integer")
        if type(catalog) is not dict or any(
            type(key) is not str
            or type(item) is not ItemDefinition
            or key != item.item_id
            for key, item in catalog.items()
        ):
            raise InventoryError("catalog keys must match item definitions")
        self._catalog = dict(catalog)
        self.slot_limit = slot_limit
        self._players: dict[str, dict[str, int]] = {}
        self._lock = RLock()

    def _validate(self, player_id: str, item_id: str, quantity: int) -> ItemDefinition:
        if type(player_id) is not str or not player_id.strip():
            raise InventoryError("player_id required")
        if type(item_id) is not str or not item_id:
            raise InventoryError("item_id required")
        definition = self._catalog.get(item_id)
        if definition is None:
            raise InventoryError("unknown item")
        if type(quantity) is not int or quantity < 1:
            raise InventoryError("quantity must be positive integer")
        return definition

    def snapshot(self, player_id: str) -> dict[str, int]:
        if type(player_id) is not str or not player_id.strip():
            raise InventoryError("player_id required")
        with self._lock:
            return dict(self._players.get(player_id, {}))

    def grant(self, player_id: str, item_id: str, quantity: int) -> dict[str, int]:
        with self._lock:
            definition = self._validate(player_id, item_id, quantity)
            state = dict(self._players.get(player_id, {}))
            new_total = state.get(item_id, 0) + quantity
            if new_total > definition.stack_limit:
                raise InventoryError("stack limit exceeded")
            if item_id not in state and len(state) >= self.slot_limit:
                raise InventoryError("inventory full")
            state[item_id] = new_total
            self._players[player_id] = state
            return dict(state)

    def consume(self, player_id: str, item_id: str, quantity: int) -> dict[str, int]:
        with self._lock:
            self._validate(player_id, item_id, quantity)
            state = dict(self._players.get(player_id, {}))
            if state.get(item_id, 0) < quantity:
                raise InventoryError("insufficient items")
            remaining = state[item_id] - quantity
            if remaining:
                state[item_id] = remaining
            else:
                del state[item_id]
            self._players[player_id] = state
            return dict(state)

    def consume_many(
        self, player_id: str, requirements: dict[str, int]
    ) -> dict[str, int]:
        """Consume several stacks as one in-process, thread-safe mutation.

        This is not a persistent transaction, cross-process lock, or AOW
        recipe/economy contract.
        """
        if type(requirements) is not dict or not requirements:
            raise InventoryError("requirements must be a non-empty dict")
        if type(player_id) is not str or not player_id.strip():
            raise InventoryError("player_id required")

        with self._lock:
            state = dict(self._players.get(player_id, {}))
            for item_id, quantity in requirements.items():
                self._validate(player_id, item_id, quantity)
                if state.get(item_id, 0) < quantity:
                    raise InventoryError("insufficient items")

            updated = dict(state)
            for item_id, quantity in requirements.items():
                remaining = updated[item_id] - quantity
                if remaining:
                    updated[item_id] = remaining
                else:
                    del updated[item_id]

            self._players[player_id] = updated
            return dict(updated)
