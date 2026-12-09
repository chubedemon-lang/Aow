"""Redacted AArch64 delegate method-pointer argument evidence.

This bounded CFG pass follows ADR/ADRP, 64-bit ADD-immediate and
ADD-register address calculations, relocation-backed LDR X (unsigned immediate
and UXTX register-offset forms), and unshifted MOV X copies. It reports metadata
method labels at allowlisted direct delegate-constructor calls, never pointer
values, addresses, instructions, APK bytes, or packet data.

The configured argument register is a static candidate only. This is not a
complete AArch64 emulator, ABI proof, delegate runtime trace, or wire contract.
"""
import struct

from tools.aarch64_call_argument_evidence import (
    _CALLER_SAVED_REGISTERS,
    _NOP,
    _build_control_flow_blocks,
    _decode_bl_target,
    _decode_conditional_branch_target,
    _decode_move_register,
    _decode_move_wide,
    _decode_add_immediate,
    _decode_sub_immediate,
    _decode_orr_immediate,
    _decode_unconditional_branch_target,
    _is_indirect_branch,
    _is_indirect_call,
)
from tools.il2cpp_codegen_inventory import R_AARCH64_RELATIVE

_MAX_CODE_WINDOW_BYTES = 64 * 1024
_MAX_METHOD_LABEL_CHARS = 4096
_MAX_METHOD_LABELS_PER_TARGET = 4096
_MAX_METHOD_TARGET_CANDIDATES = 4096
_MAX_TARGET_PREFIXES = 64
_MAX_TARGET_PREFIX_CHARS = 512
_MASK64 = 0xFFFFFFFFFFFFFFFF


def _sign_extend(value, bits):
    sign = 1 << (bits - 1)
    return value - (1 << bits) if value & sign else value


def _decode_adr(word, pc):
    if (word & 0x9F000000) != 0x10000000:
        return None
    immediate = (((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 0x3)
    destination = word & 0x1F
    if destination == 31:
        return None
    return destination, pc + _sign_extend(immediate, 21)


def _decode_adrp(word, pc):
    if (word & 0x9F000000) != 0x90000000:
        return None
    immediate = (((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 0x3)
    destination = word & 0x1F
    if destination == 31:
        return None
    page = (pc & ~0xFFF) + (_sign_extend(immediate, 21) << 12)
    return destination, page


def _decode_add_x_immediate(word):
    if (word & 0xFF800000) != 0x91000000:
        return None
    destination = word & 0x1F
    source = (word >> 5) & 0x1F
    if destination == 31 or source == 31:
        return None
    immediate = (word >> 10) & 0xFFF
    if word & (1 << 22):
        immediate <<= 12
    return destination, source, immediate


def _decode_add_x_register(word):
    """Decode ADD Xd, Xn, Xm, LSL #shift (without flag updates)."""
    if (word & 0xFFE00000) != 0x8B000000:
        return None
    destination = word & 0x1F
    source = (word >> 5) & 0x1F
    index = (word >> 16) & 0x1F
    if destination == 31 or source == 31 or index == 31:
        return None
    return destination, source, index, (word >> 10) & 0x3F


def _decode_ldr_x_register(word):
    """Decode LDR Xt, [Xn, Xm, UXTX{, LSL #3}] only.

    Other extend modes are unsupported because this pass tracks unsigned
    pointer/index values rather than signed or 32-bit index semantics.
    """
    if type(word) is not int or not 0 <= word <= 0xFFFFFFFF:
        return None
    if (word & 0xFFE00C00) != 0xF8600800:
        return None
    destination = word & 0x1F
    base = (word >> 5) & 0x1F
    index = (word >> 16) & 0x1F
    option = (word >> 13) & 0x7
    scaled = (word >> 12) & 1
    if destination == 31 or base == 31 or index == 31 or option != 0x3:
        return None
    return destination, base, index, (3 if scaled else 0)


def _decode_ldr_x_unsigned(word):
    if (word & 0xFFC00000) != 0xF9400000:
        return None
    destination = word & 0x1F
    base = (word >> 5) & 0x1F
    if destination == 31 or base == 31:
        return None
    offset = ((word >> 10) & 0xFFF) * 8
    return destination, base, offset


def _decode_w_register_write_destination(word):
    """Return a destination written by supported 32-bit arithmetic forms.

    These instructions zero-extend their W result into the corresponding X
    register. They are not pointer-preserving operations in this analysis.
    """
    if type(word) is int and 0 <= word <= 0xFFFFFFFF and not (word & 0x80000000):
        # ADDS/SUBS (immediate), W form. The S bit distinguishes these
        # encodings from the unflagged ADD/SUB forms decoded elsewhere.
        if (word & 0x7F800000) in (0x31000000, 0x71000000):
            destination = word & 0x1F
            return destination if destination != 31 else None

    decoded = _decode_move_wide(word)
    if decoded is not None:
        _, destination, _, _, width_mask = decoded
        return destination if width_mask == 0xFFFFFFFF and destination != 31 else None
    for decoder in (_decode_add_immediate, _decode_sub_immediate, _decode_orr_immediate):
        decoded = decoder(word)
        if decoded is not None:
            destination, _, _, width_mask = decoded
            if width_mask == 0xFFFFFFFF and destination != 31:
                return destination
    return None


def _method_name_from_label(label):
    """Return a method name only for the canonical metadata /pN suffix."""
    if type(label) is not str or len(label) > _MAX_METHOD_LABEL_CHARS:
        return None
    method_name, separator, arity = label.rpartition("/p")
    if not separator or not method_name or "/p" in method_name:
        return None
    if not arity.isascii() or not arity.isdigit():
        return None
    # IL2CPP method parameter_count is an unsigned 16-bit metadata field.
    # Reject non-canonical leading zeroes and out-of-range values without
    # converting an attacker-controlled, arbitrarily long decimal string.
    if len(arity) > 5 or (len(arity) > 1 and arity.startswith("0")):
        return None
    if len(arity) == 5 and arity > "65535":
        return None
    return method_name


def _method_labels(labels):
    """Return labels only when every metadata association is representable."""
    # Only ordered containers preserve the number of metadata associations.
    # A set may already have collapsed duplicate entries and could manufacture
    # a false unique target, so unordered collections are deliberately rejected.
    if type(labels) not in (tuple, list) or len(labels) > _MAX_METHOD_LABELS_PER_TARGET:
        return []
    # Filtering malformed associations could turn [valid, invalid] into a
    # false unique match. Also require the exact label format emitted from
    # IL2CPP method metadata before using a label as identity evidence.
    if any(_method_name_from_label(label) is None for label in labels):
        return []
    return sorted(labels)


def _matches_target_prefix(method_label, prefixes):
    """Match a canonical method label at an exact namespace/type boundary."""
    method_name = _method_name_from_label(method_label)
    if method_name is None:
        return False
    return any(
        method_name == prefix or method_name.endswith("." + prefix)
        for prefix in prefixes
    )


def summarize_delegate_method_pointer_arguments(
    code,
    start_va,
    method_targets,
    relocations,
    *,
    target_prefixes=("OnMessageReceivedDelegate::.ctor",),
    argument_registers=(2,),
    descriptor_method_targets=None,
    static_memory_values=None,
    encoded_method_usage_targets=None,
):
    """Summarize candidate method-pointer arguments at delegate constructors.

    The default x2 register is a candidate for the second declared managed
    constructor parameter on the observed AArch64 call shape; it is not an ABI
    proof. The caller must provide metadata-backed method targets and ELF
    relocations from the same authorized offline analysis pass.

    A unique metadata method label is emitted only when the tracked register
    value exactly matches one metadata-backed executable entry, or when an
    explicitly supplied descriptor-to-method mapping resolves it to exactly
    one such entry. The descriptor mapping must come from the same authorized
    offline analysis pass; this function does not infer object layouts.
    Missing, ambiguous, or unsupported values remain unresolved without
    publishing the underlying address.
    """
    if type(code) is not bytes or len(code) % 4:
        raise ValueError("AArch64 code window must be a multiple of four bytes")
    if len(code) > _MAX_CODE_WINDOW_BYTES:
        raise ValueError("AArch64 code window exceeds the 64 KiB analysis limit")
    if type(start_va) is not int or not 0 <= start_va <= _MASK64 or start_va % 4:
        raise ValueError(
            "AArch64 code window start must be an aligned unsigned 64-bit address"
        )
    if code and start_va > _MASK64 - (len(code) - 4):
        raise ValueError(
            "AArch64 code window exceeds the unsigned 64-bit address space"
        )
    if type(method_targets) is not dict or type(relocations) is not dict:
        raise ValueError("method_targets and relocations must be built-in dictionaries")
    address_mappings = [
        ("method_targets", method_targets),
        ("relocations", relocations),
    ]
    if descriptor_method_targets is not None:
        if type(descriptor_method_targets) is not dict:
            raise ValueError("descriptor_method_targets must be a built-in dictionary")
        address_mappings.append(
            ("descriptor_method_targets", descriptor_method_targets)
        )
    for mapping_name, mapping in address_mappings:
        if any(
            type(address) is not int or not 0 <= address <= _MASK64
            for address in mapping
        ):
            raise ValueError(
                f"{mapping_name} keys must be unsigned 64-bit addresses"
            )
    if static_memory_values is not None:
        if type(static_memory_values) is not dict:
            raise ValueError("static_memory_values must be a built-in dictionary")
        if any(
            type(address) is not int or not 0 <= address <= _MASK64
            or type(value) is not int or not 0 <= value <= _MASK64
            for address, value in static_memory_values.items()
        ):
            raise ValueError(
                "static_memory_values must map unsigned 64-bit addresses to words"
            )
    if encoded_method_usage_targets is not None:
        if type(encoded_method_usage_targets) is not dict:
            raise ValueError("encoded_method_usage_targets must be a built-in dictionary")
        for token, targets in encoded_method_usage_targets.items():
            if type(token) is not int or not 0 <= token <= 0xFFFFFFFF:
                raise ValueError(
                    "encoded_method_usage_targets keys must be unsigned 32-bit tokens"
                )
            candidates = (targets,) if type(targets) is int else targets
            if (
                type(candidates) not in (tuple, list)
                or not candidates
                or len(candidates) > _MAX_METHOD_TARGET_CANDIDATES
                or any(
                    type(target) is not int or not 0 <= target <= _MASK64
                    for target in candidates
                )
            ):
                raise ValueError(
                    "encoded_method_usage_targets values must be executable address candidates"
                )
    if (
        type(target_prefixes) not in (tuple, list, set, frozenset)
        or not target_prefixes
        or len(target_prefixes) > _MAX_TARGET_PREFIXES
        or any(
            type(item) is not str
            or not item
            or len(item) > _MAX_TARGET_PREFIX_CHARS
            for item in target_prefixes
        )
    ):
        raise ValueError("target_prefixes must be a non-empty collection of strings")
    if (
        type(argument_registers) not in (tuple, list)
        or not argument_registers
        or any(type(item) is not int or not 0 <= item <= 7 for item in argument_registers)
        or len(set(argument_registers)) != len(argument_registers)
    ):
        raise ValueError("argument_registers must be unique register indexes in 0..7")
    if not code:
        return []

    words = list(struct.unpack("<" + "I" * (len(code) // 4), code))
    blocks, successors = _build_control_flow_blocks(words, start_va)
    if not blocks:
        return []

    reachable = set()
    pending = [0]
    while pending:
        block_index = pending.pop()
        if block_index in reachable:
            continue
        reachable.add(block_index)
        pending.extend(successors[block_index] - reachable)

    predecessors = [set() for _ in blocks]
    for source in reachable:
        for destination in successors[source]:
            if destination in reachable:
                predecessors[destination].add(source)

    call_ordinals = {}
    ordinal = 0
    for index, word in enumerate(words):
        if _decode_bl_target(word, start_va + index * 4) is not None:
            call_ordinals[index] = ordinal
            ordinal += 1

    outgoing_states = {}
    observations = []
    for block_index, (block_start, block_end) in enumerate(blocks):
        if block_index not in reachable:
            continue

        incoming = predecessors[block_index]
        if block_index == 0 or not incoming:
            registers = {}
        elif all(
            predecessor < block_index and predecessor in outgoing_states
            for predecessor in incoming
        ):
            # A value survives a forward join only when every incoming path
            # independently proves the exact same value. Conflicting or
            # missing definitions are dropped; backedges are never iterated.
            states = [outgoing_states[pred] for pred in sorted(incoming)]
            registers = {
                register: value
                for register, value in states[0].items()
                if all(state.get(register) == value for state in states[1:])
            }
        else:
            # A backedge or not-yet-available predecessor is unresolved.
            registers = {}

        for instruction_index in range(block_start, block_end):
            word = words[instruction_index]
            pc = start_va + instruction_index * 4

            adr = _decode_adr(word, pc)
            if adr is not None:
                destination, address = adr
                registers[destination] = address & _MASK64
                continue

            adrp = _decode_adrp(word, pc)
            if adrp is not None:
                destination, address = adrp
                registers[destination] = address & _MASK64
                continue

            add = _decode_add_x_immediate(word)
            if add is not None:
                destination, source, immediate = add
                if source in registers:
                    registers[destination] = (registers[source] + immediate) & _MASK64
                else:
                    registers.pop(destination, None)
                continue

            add_register = _decode_add_x_register(word)
            if add_register is not None:
                destination, source, index, shift = add_register
                base_value = registers.get(source)
                index_value = registers.get(index)
                if base_value is not None and index_value is not None:
                    effective_address = base_value + (index_value << shift)
                    if effective_address <= _MASK64:
                        registers[destination] = effective_address
                    else:
                        registers.pop(destination, None)
                else:
                    registers.pop(destination, None)
                continue

            register_load = _decode_ldr_x_register(word)
            if register_load is not None:
                destination, base_register, index_register, shift = register_load
                base = registers.get(base_register)
                index = registers.get(index_register)
                effective_address = None
                relocation = None
                if base is not None and index is not None:
                    offset = index << shift
                    if offset <= _MASK64 and base <= _MASK64 - offset:
                        effective_address = base + offset
                        relocation = relocations.get(effective_address)
                if (
                    type(relocation) is tuple
                    and len(relocation) == 2
                    and type(relocation[0]) is int
                    and relocation[0] == R_AARCH64_RELATIVE
                    and type(relocation[1]) is int
                    and 0 <= relocation[1] <= _MASK64
                ):
                    registers[destination] = relocation[1]
                elif (
                    relocation is None
                    and effective_address is not None
                    and static_memory_values is not None
                    and effective_address in static_memory_values
                ):
                    registers[destination] = static_memory_values[effective_address]
                else:
                    registers.pop(destination, None)
                continue

            load = _decode_ldr_x_unsigned(word)
            if load is not None:
                destination, base_register, offset = load
                base = registers.get(base_register)
                effective_address = None
                relocation = None
                if base is not None and base <= _MASK64 - offset:
                    effective_address = base + offset
                    relocation = relocations.get(effective_address)
                if (
                    type(relocation) is tuple
                    and len(relocation) == 2
                    and type(relocation[0]) is int
                    and relocation[0] == R_AARCH64_RELATIVE
                    and type(relocation[1]) is int
                    and 0 <= relocation[1] <= _MASK64
                ):
                    registers[destination] = relocation[1]
                elif (
                    relocation is None
                    and effective_address is not None
                    and static_memory_values is not None
                    and effective_address in static_memory_values
                ):
                    registers[destination] = static_memory_values[effective_address]
                else:
                    registers.pop(destination, None)
                continue

            move = _decode_move_register(word)
            if move is not None:
                destination, source, width_mask = move
                if width_mask == _MASK64 and destination != 31:
                    if source == 31:
                        registers[destination] = 0
                    elif source in registers:
                        registers[destination] = registers[source]
                    else:
                        registers.pop(destination, None)
                else:
                    # W-register copies and writes to XZR are not pointer evidence.
                    if destination != 31:
                        registers.pop(destination, None)
                continue

            w_write = _decode_w_register_write_destination(word)
            if w_write is not None:
                registers.pop(w_write, None)
                continue

            target = _decode_bl_target(word, pc)
            if target is not None:
                labels = _method_labels(method_targets.get(target, ()))
                if len(labels) == 1 and _matches_target_prefix(
                    labels[0], target_prefixes
                ):
                    pointer_arguments = {}
                    for register in argument_registers:
                        name = f"x{register}"
                        if register not in registers:
                            pointer_arguments[name] = {"resolution": "unknown"}
                            continue
                        candidate_value = registers[register]
                        # A descriptor association, when explicitly supplied,
                        # takes precedence over direct-entry matching. The
                        # mapping is caller-derived from the same private
                        # offline pass; this analyzer never guesses a layout.
                        if (
                            descriptor_method_targets is not None
                            and candidate_value in descriptor_method_targets
                        ):
                            descriptor_targets = descriptor_method_targets[candidate_value]
                            if type(descriptor_targets) is int:
                                descriptor_targets = (descriptor_targets,)
                            if (
                                type(descriptor_targets) not in (tuple, list)
                                or not descriptor_targets
                                or len(descriptor_targets) > _MAX_METHOD_TARGET_CANDIDATES
                                or any(
                                    type(item) is not int or not 0 <= item <= _MASK64
                                    for item in descriptor_targets
                                )
                            ):
                                pointer_arguments[name] = {
                                    "resolution": "unresolved_metadata_method"
                                }
                            elif len(descriptor_targets) != 1:
                                pointer_arguments[name] = {
                                    "resolution": "ambiguous_metadata_method"
                                }
                            else:
                                descriptor_labels = _method_labels(
                                    method_targets.get(descriptor_targets[0], ())
                                )
                                if len(descriptor_labels) == 1:
                                    pointer_arguments[name] = {
                                        "resolution": "unique_metadata_method",
                                        "method": descriptor_labels[0],
                                        "via": "descriptor_metadata",
                                    }
                                elif len(descriptor_labels) > 1:
                                    pointer_arguments[name] = {
                                        "resolution": "ambiguous_metadata_method"
                                    }
                                else:
                                    pointer_arguments[name] = {
                                        "resolution": "unresolved_metadata_method"
                                    }
                        elif (
                            encoded_method_usage_targets is not None
                            and candidate_value in encoded_method_usage_targets
                        ):
                            encoded_targets = encoded_method_usage_targets[candidate_value]
                            if type(encoded_targets) is int:
                                encoded_targets = (encoded_targets,)
                            if len(encoded_targets) != 1:
                                pointer_arguments[name] = {
                                    "resolution": "ambiguous_metadata_method"
                                }
                            else:
                                encoded_labels = _method_labels(
                                    method_targets.get(encoded_targets[0], ())
                                )
                                if len(encoded_labels) == 1:
                                    pointer_arguments[name] = {
                                        "resolution": "unique_metadata_method",
                                        "method": encoded_labels[0],
                                        "via": "encoded_metadata_usage",
                                    }
                                elif len(encoded_labels) > 1:
                                    pointer_arguments[name] = {
                                        "resolution": "ambiguous_metadata_method"
                                    }
                                else:
                                    pointer_arguments[name] = {
                                        "resolution": "unresolved_metadata_method"
                                    }
                        else:
                            candidate_labels = _method_labels(
                                method_targets.get(candidate_value, ())
                            )
                            if len(candidate_labels) == 1:
                                pointer_arguments[name] = {
                                    "resolution": "unique_metadata_method",
                                    "method": candidate_labels[0],
                                }
                            elif len(candidate_labels) > 1:
                                pointer_arguments[name] = {
                                    "resolution": "ambiguous_metadata_method"
                                }
                            else:
                                pointer_arguments[name] = {
                                    "resolution": "unresolved_metadata_method"
                                }
                    observations.append({
                        "linear_window_call_ordinal": call_ordinals[instruction_index],
                        "control_flow_block_index": block_index,
                        "instruction_index": instruction_index,
                        "target_method": labels[0],
                        "candidate_method_pointer_arguments": pointer_arguments,
                    })
                for register in _CALLER_SAVED_REGISTERS:
                    registers.pop(register, None)
                continue

            if _is_indirect_call(word):
                for register in _CALLER_SAVED_REGISTERS:
                    registers.pop(register, None)
                continue

            if (
                _decode_conditional_branch_target(word, pc) is not None
                or _decode_unconditional_branch_target(word, pc) is not None
                or _is_indirect_branch(word)
            ):
                continue

            if word != _NOP:
                registers.clear()

        outgoing_states[block_index] = registers

    return sorted(
        observations,
        key=lambda item: item["linear_window_call_ordinal"],
    )


def _decode_str_x_unsigned(word):
    """Decode STR Xrt, [Xn, #imm12*8] without exposing the offset."""
    if type(word) is not int or not 0 <= word <= 0xFFFFFFFF:
        return None
    if (word & 0xFFC00000) != 0xF9000000:
        return None
    source = word & 0x1F
    base = (word >> 5) & 0x1F
    if source == 31 or base == 31:
        return None
    offset = ((word >> 10) & 0xFFF) * 8
    return source, base, offset


def _is_stack_prologue_store(word):
    """Recognize only common SP-based STR/STP prologue stores."""
    if type(word) is not int or not 0 <= word <= 0xFFFFFFFF:
        return False
    if ((word >> 5) & 0x1F) != 31:
        return False
    return (word & 0xFFC00000) in {
        0xF8000000,  # STR X, pre/post-index
        0xF9000000,  # STR X, unsigned offset
        0xB8000000,  # STR W, pre/post-index
        0xB9000000,  # STR W, unsigned offset
        0xA8800000,  # STP X, post-index
        0xA9000000,  # STP X, signed offset
        0xA9800000,  # STP X, pre-index
        0x28800000,  # STP W, post-index
        0x29000000,  # STP W, signed offset
        0x29800000,  # STP W, pre-index
    }


def summarize_delegate_constructor_argument_shape(
    code, *, argument_register=2, receiver_register=0
):
    """Report a redacted straight-line argument/receiver access shape.

    This is intended for a bounded delegate-constructor entry window. It
    follows only 64-bit MOV copies, unsigned-offset LDR X and STR X operations
    before the first call or control-flow transfer. Unknown instructions after
    the first dereference terminate the scan. The output contains booleans only:
    it never publishes field offsets, native addresses or instruction words.

    The default x2/x0 registers are candidates from the observed call shape,
    not an ABI proof. A dereference-and-retain pattern is pointer-like evidence;
    it does not identify the argument's managed type or callback target.
    """
    if type(code) is not bytes or len(code) % 4:
        raise ValueError("AArch64 code window must be a multiple of four bytes")
    if len(code) > _MAX_CODE_WINDOW_BYTES:
        raise ValueError("AArch64 code window exceeds the 64 KiB analysis limit")
    for name, register in (
        ("argument_register", argument_register),
        ("receiver_register", receiver_register),
    ):
        if type(register) is not int or not 0 <= register <= 30:
            raise ValueError(f"{name} must be an AArch64 general register index")
    if argument_register == receiver_register:
        raise ValueError("argument and receiver registers must differ")
    if not code:
        return {
            "argument_register": f"x{argument_register}",
            "receiver_register": f"x{receiver_register}",
            "argument_pointer_dereferenced": False,
            "argument_pointer_retained_on_receiver": False,
            "dereferenced_value_retained_on_receiver": False,
            "straight_line_prefix_only": True,
        }

    words = struct.unpack("<" + "I" * (len(code) // 4), code)
    argument_aliases = {argument_register}
    receiver_aliases = {receiver_register}
    loaded_from_argument = set()
    dereferenced = False
    retained_argument = False
    retained_loaded_value = False
    tracking_started = False

    for index, word in enumerate(words):
        pc = index * 4
        if (
            _decode_bl_target(word, pc) is not None
            or _is_indirect_call(word)
            or _decode_conditional_branch_target(word, pc) is not None
            or _decode_unconditional_branch_target(word, pc) is not None
            or _is_indirect_branch(word)
        ):
            break

        move = _decode_move_register(word)
        if move is not None:
            destination, source, width_mask = move
            if destination != 31:
                if width_mask == _MASK64 and source in argument_aliases:
                    argument_aliases.add(destination)
                else:
                    argument_aliases.discard(destination)
                if width_mask == _MASK64 and source in receiver_aliases:
                    receiver_aliases.add(destination)
                else:
                    receiver_aliases.discard(destination)
                if width_mask == _MASK64 and source in loaded_from_argument:
                    loaded_from_argument.add(destination)
                else:
                    loaded_from_argument.discard(destination)
            continue

        load = _decode_ldr_x_unsigned(word)
        if load is not None:
            destination, base, _offset = load
            loaded_from_argument_base = base in argument_aliases
            if destination != 31:
                argument_aliases.discard(destination)
                receiver_aliases.discard(destination)
                loaded_from_argument.discard(destination)
                if loaded_from_argument_base:
                    loaded_from_argument.add(destination)
                    dereferenced = True
                    tracking_started = True
            continue

        store = _decode_str_x_unsigned(word)
        if store is not None:
            source, base, _offset = store
            if base in receiver_aliases:
                if source in argument_aliases:
                    retained_argument = True
                if source in loaded_from_argument:
                    retained_loaded_value = True
            continue

        # Ignore only recognized SP-based save stores before tracking starts.
        # Any other unknown instruction could overwrite an argument or alias,
        # so fail closed instead of carrying stale register state.
        if not tracking_started and (word == _NOP or _is_stack_prologue_store(word)):
            continue
        break

    return {
        "argument_register": f"x{argument_register}",
        "receiver_register": f"x{receiver_register}",
        "argument_pointer_dereferenced": dereferenced,
        "argument_pointer_retained_on_receiver": retained_argument,
        "dereferenced_value_retained_on_receiver": retained_loaded_value,
        "straight_line_prefix_only": True,
    }
