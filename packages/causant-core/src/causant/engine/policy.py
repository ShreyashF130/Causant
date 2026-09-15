from enum import Enum

class EnforcementMode(str, Enum):
    OBSERVE = "observe"
    SANITIZE = "sanitize"
    BLOCK = "block"

class CausantSecurityException(Exception):
    """Raised when the agent is in BLOCK mode and a severe threat is detected."""
    pass