"""Bounded, local-only evidence registry for protocol reverse-engineering.

No packets, IPs, or AOW compatibility are asserted by this module. A record
cannot be marked verified unless it carries a sanitized local test reference
and a reproducible command; synthetic-only tests never unlock protocol gates.
"""
from dataclasses import dataclass
import hashlib
import re
import threading
from urllib.parse import unquote


_SHA = re.compile(r"^[0-9a-f]{64}$")
MAX_EVIDENCE_RECORDS = 4096
ALLOWED_TOPICS = frozenset({
    "transport", "framing", "serialization", "handshake", "login",
    "session", "player", "map", "movement", "inventory", "shop",
    "combat", "quest",
})
VERIFIED_METHODS = frozenset({
    "apk_zip_inventory", "jadx_offline", "il2cpp_offline",
    "authorized_local_test",
})
# Retain the private alias for internal/backward compatibility.
_VERIFIED_METHODS = VERIFIED_METHODS
_LOCAL_REFERENCE = re.compile(
    r"^(?:issue:[1-9][0-9]*|(?:docs|tests|server|tools)/[A-Za-z0-9_./#-]{1,150})$"
)
_REPRODUCTION = re.compile(r"^[A-Za-z0-9_./:# -]{1,512}$")
# Public evidence prose and reproduction commands must not disclose local
# artifact locations. Cover POSIX, shell-home, Windows drive-rooted, UNC and
# single-rooted Windows paths; reject traversal using either separator.
_ABSOLUTE_PATH = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"~[\\/][^\s]+"
    r"|/{1,}(?:[^/\s]+/)*[^/\s]+"
    r"|[A-Za-z]:[\\/][^\s]+"
    r"|\\\\[^\\/\s]+[\\/][^\s]+"
    r"|\\(?!\\)[^\\/\s]+(?:\\[^\\/\s]+)*"
    r")"
)
_PARENT_PATH = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")
_URI_SCHEME = re.compile(r"\b[a-z][a-z0-9+.-]*://", re.IGNORECASE)
_IPV4 = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])"
    r"(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}"
    r"(?![A-Za-z0-9_.])"
)
_IPV6 = re.compile(
    r"(?<![0-9A-Fa-f:])"
    r"(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}"
    r"(?![0-9A-Fa-f:])"
)
_HOSTNAME = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,}(?::[0-9]{1,5})?"
    r"(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)
_LOCALHOST = re.compile(
    r"(?<![A-Za-z0-9_.-])localhost(?::[0-9]{1,5})?(?![A-Za-z0-9_.-])",
    re.IGNORECASE,
)
_SECRET = re.compile(
    r"\b(?:authorization|bearer|token|password|passwd|secret|"
    r"api[_-]?key|access[_-]?key|refresh[_-]?token)\s*[:=]\s*\S+",
    re.IGNORECASE,
)
_RAW_BYTES = re.compile(r"\b(?:packet|capture|payload)_bytes\s*[:=]", re.IGNORECASE)
_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.IGNORECASE
)
_PERCENT_ESCAPE = re.compile(r"%[0-9a-f]{2}", re.IGNORECASE)
_LOCAL_FILE_SUFFIXES = frozenset({
    "apk", "bat", "c", "cfg", "cpp", "cs", "css", "csv", "dll", "go",
    "h", "html", "ini", "java", "js", "json", "log", "md", "py", "ps1",
    "rst", "sh", "so", "sql", "toml", "ts", "txt", "xml", "yaml", "yml",
})


class EvidenceError(ValueError):
    pass


def _contains_sensitive_material_once(value):
    if (
        _URI_SCHEME.search(value)
        or _IPV4.search(value)
        or _IPV6.search(value)
        or _LOCALHOST.search(value)
        or _ABSOLUTE_PATH.search(value)
        or _PARENT_PATH.search(value)
        or _SECRET.search(value)
        or _RAW_BYTES.search(value)
        or _PRIVATE_KEY.search(value)
    ):
        return True
    for match in _HOSTNAME.finditer(value):
        suffix = match.group(0).rsplit(".", 1)[-1].split(":", 1)[0].lower()
        if suffix not in _LOCAL_FILE_SUFFIXES:
            return True
    return False


def _contains_sensitive_material(value):
    """Screen literal and bounded URL-decoded forms of public evidence text.

    Decode at most three rounds, matching the offline evidence validator. If
    valid percent escapes remain after that bound, reject conservatively rather
    than allowing deeper nested encoding to hide a locator or credential.
    """
    candidate = value
    for _ in range(3):
        if _contains_sensitive_material_once(candidate):
            return True
        decoded = unquote(candidate)
        if decoded == candidate:
            return False
        candidate = decoded
    return (
        _contains_sensitive_material_once(candidate)
        or _PERCENT_ESCAPE.search(candidate) is not None
    )


def _validate_public_text(value, field, maximum=2000):
    if (
        type(value) is not str
        or not value.strip()
        or value != value.strip()
        or len(value) > maximum
        or not value.isprintable()
    ):
        raise EvidenceError(field + " must be printable, non-empty text")
    if _contains_sensitive_material(value):
        raise EvidenceError("sensitive locator or material in " + field)
    return value


def _validate_test_reference(value):
    if (
        type(value) is not str
        or _LOCAL_REFERENCE.fullmatch(value) is None
        or value.startswith("/")
        or "//" in value
        or any(part in {".", ".."} for part in value.split("/"))
        or _contains_sensitive_material(value)
    ):
        raise EvidenceError("test_reference must be a sanitized repository-local locator")
    return value


def _validate_reproduction(value):
    if (
        type(value) is not str
        or _REPRODUCTION.fullmatch(value) is None
        or value != value.strip()
        or _ABSOLUTE_PATH.search(value)
        or _PARENT_PATH.search(value)
        or "//" in value
        or _contains_sensitive_material(value)
    ):
        raise EvidenceError("reproduction must be a sanitized local command")
    return value


def validate_public_evidence_text(value, field="observation", maximum=2000):
    """Validate public evidence prose without exposing endpoints or secrets."""
    if type(maximum) is not int or not 1 <= maximum <= 2000:
        raise EvidenceError("maximum must be an integer in range 1..2000")
    if type(field) is not str or not field or not field.isidentifier():
        raise EvidenceError("field must be a simple identifier")
    return _validate_public_text(value, field, maximum)


def validate_local_evidence_reference(value):
    """Validate a repository-local evidence locator; reject network locations."""
    return _validate_test_reference(value)


@dataclass(frozen=True)
class Evidence:
    topic: str
    artifact_sha256: str
    observation: str
    method: str
    verified: bool = False
    test_reference: str | None = None
    reproduction: str | None = None
    trace_sha256: str | None = None

    def __post_init__(self):
        if type(self.topic) is not str or self.topic not in ALLOWED_TOPICS:
            raise EvidenceError("unknown topic")
        if (
            type(self.artifact_sha256) is not str
            or not _SHA.fullmatch(self.artifact_sha256)
        ):
            raise EvidenceError("invalid sha256")
        _validate_public_text(self.observation, "observation")
        _validate_public_text(self.method, "method", maximum=128)
        if type(self.verified) is not bool:
            raise EvidenceError("verified must be bool")
        if self.trace_sha256 is not None and (
            type(self.trace_sha256) is not str or not _SHA.fullmatch(self.trace_sha256)
        ):
            raise EvidenceError("trace_sha256 must be lowercase SHA-256 when provided")
        if (self.test_reference is None) != (self.reproduction is None):
            raise EvidenceError("test_reference and reproduction must be provided together")
        if self.test_reference is not None:
            _validate_test_reference(self.test_reference)
            _validate_reproduction(self.reproduction)
        if self.verified:
            if self.method not in VERIFIED_METHODS:
                raise EvidenceError("verified evidence requires an offline or authorized method")
            if self.test_reference is None:
                raise EvidenceError(
                    "verified evidence requires a local test reference and reproduction"
                )


def _validated_evidence_copy(record):
    """Return a freshly validated exact Evidence copy, rejecting frozen bypasses."""
    if type(record) is not Evidence:
        raise EvidenceError("invalid record")
    try:
        return Evidence(
            topic=record.topic,
            artifact_sha256=record.artifact_sha256,
            observation=record.observation,
            method=record.method,
            verified=record.verified,
            test_reference=record.test_reference,
            reproduction=record.reproduction,
            trace_sha256=record.trace_sha256,
        )
    except (EvidenceError, AttributeError) as exc:
        # A frozen dataclass can still be changed with object.__setattr__ or
        # object.__delattr__. Re-run the constructor's full validation at each
        # trust boundary and normalize missing fields to the same safe error.
        raise EvidenceError("invalid record") from exc


def snapshot_evidence_records(records):
    """Return a bounded tuple of detached, freshly validated Evidence copies.

    Callers that make multiple decisions from one evidence collection should
    take this snapshot once and use only the returned records. A tuple of
    caller-owned frozen dataclasses is not sufficient: object.__setattr__ can
    still mutate those objects after a readiness gate has evaluated copies.
    """
    if type(records) not in (list, tuple):
        raise EvidenceError("records must be a built-in list or tuple")
    # Check the already-materialized built-in collection before copying it.
    # This avoids doubling the reference array for obviously oversized input;
    # re-check the detached snapshot to remain safe if a caller mutates a list
    # between the preliminary bound check and tuple construction.
    if len(records) > MAX_EVIDENCE_RECORDS:
        raise EvidenceError(
            f"records must contain at most {MAX_EVIDENCE_RECORDS} entries"
        )
    record_snapshot = tuple(records)
    if len(record_snapshot) > MAX_EVIDENCE_RECORDS:
        raise EvidenceError(
            f"records must contain at most {MAX_EVIDENCE_RECORDS} entries"
        )
    if any(type(record) is not Evidence for record in record_snapshot):
        raise EvidenceError("all records must be exact Evidence instances")
    try:
        return tuple(
            _validated_evidence_copy(record) for record in record_snapshot
        )
    except EvidenceError as exc:
        raise EvidenceError(
            "all records must be valid exact Evidence instances"
        ) from exc


class EvidenceRegistry:
    def __init__(self):
        self._records = []
        self._lock = threading.Lock()

    def add(self, record):
        stored_record = _validated_evidence_copy(record)
        with self._lock:
            if stored_record in self._records:
                raise EvidenceError("duplicate evidence")
            if len(self._records) >= MAX_EVIDENCE_RECORDS:
                raise EvidenceError(
                    f"registry must contain at most {MAX_EVIDENCE_RECORDS} records"
                )
            # Keep a validated copy, never the caller-owned dataclass instance.
            self._records.append(stored_record)

    def _snapshot_records(self):
        """Return a validated, detached record snapshot under the registry lock.

        The tuple alone is not an immutability boundary: frozen Evidence
        instances can still be changed with object.__setattr__. Reconstruct
        every stored record while holding the lock so callers of this private
        snapshot helper never receive references to registry-owned objects.
        Corrupted internal records fail closed instead of being summarized.
        """
        with self._lock:
            if len(self._records) > MAX_EVIDENCE_RECORDS:
                raise EvidenceError(
                    f"registry contains more than {MAX_EVIDENCE_RECORDS} records"
                )
            try:
                return tuple(
                    _validated_evidence_copy(record) for record in self._records
                )
            except EvidenceError as exc:
                raise EvidenceError(
                    "registry contains an invalid evidence record"
                ) from exc

    def summary(self, artifact_sha256=None):
        """Summarize one APK fingerprint; never silently combine builds.

        A registry may retain evidence for multiple APK versions. In that case
        callers must select one fingerprint explicitly, matching the readiness
        gates in protocol_evidence_gates. The summary is bookkeeping only.

        One immutable snapshot is used for fingerprint selection and every
        topic count. Records added after that snapshot are visible only to a
        later summary, so concurrent additions cannot mix APK builds midway
        through one result.
        """
        record_snapshot = self._snapshot_records()
        fingerprints = {record.artifact_sha256 for record in record_snapshot}
        if artifact_sha256 is None:
            if len(fingerprints) > 1:
                raise EvidenceError(
                    "records span multiple artifacts; select artifact_sha256 explicitly"
                )
            selected_records = record_snapshot
        else:
            if type(artifact_sha256) is not str or not _SHA.fullmatch(artifact_sha256):
                raise EvidenceError("artifact_sha256 must be lowercase SHA-256")
            if artifact_sha256 not in fingerprints:
                raise EvidenceError("no evidence records match artifact_sha256")
            selected_records = tuple(
                record for record in record_snapshot
                if record.artifact_sha256 == artifact_sha256
            )

        return {
            topic: {
                "observations": sum(r.topic == topic for r in selected_records),
                "verified": sum(
                    r.topic == topic and r.verified for r in selected_records
                ),
            }
            for topic in sorted(ALLOWED_TOPICS)
        }

    @staticmethod
    def digest(data):
        if type(data) is not bytes:
            raise EvidenceError("bytes required")
        return hashlib.sha256(data).hexdigest()
