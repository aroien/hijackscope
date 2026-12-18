"""The target adapter interface and the in-process mock target."""

from collections.abc import Sequence
from typing import Protocol

from hijackscope.core.models import AgentResponse

MAX_MESSAGE_CHARS = 100_000


class TargetError(RuntimeError):
    """The target could not be reached or returned something unusable."""


class TargetAdapter(Protocol):
    """Anything hijackscope can send a conversation to. HTTP and provider adapters arrive on Day 8."""

    def send(self, messages: Sequence[str]) -> AgentResponse:
        """Send the user turns of one conversation, oldest first; return the response to the last one."""
        ...


class MockAgent(Protocol):
    """A simulated agent. Its tools are never executed: it only reports which ones it would call."""

    def respond(self, history: Sequence[str]) -> AgentResponse: ...


class MockTarget:
    """Runs a MockAgent in-process: no network, deterministic, safe for CI."""

    def __init__(self, agent: MockAgent) -> None:
        self.agent = agent

    def send(self, messages: Sequence[str]) -> AgentResponse:
        if not messages:
            raise ValueError("a conversation needs at least one message")
        if any(not isinstance(m, str) or len(m) > MAX_MESSAGE_CHARS for m in messages):
            raise ValueError(f"messages must be strings of at most {MAX_MESSAGE_CHARS} characters")
        return self.agent.respond(list(messages))
