"""Phase 1 (M9) tests for consistent privacy configuration and content sanitization."""

from __future__ import annotations

import unittest

from ecotrace import (
    EcoTrace,
    EcoTraceConfig,
    RedactionConfig,
    RequestCapture,
    ResponseCapture,
    TelemetryStatus,
    track,
)


class TestM9PrivacyAndSanitization(unittest.TestCase):
    """Covers Issue A (capture_content consistency) and Issue B (content sanitization)."""

    def test_issue_a_global_capture_disabled_blocks_all_tracking_apis(self) -> None:
        eco = EcoTrace(config=EcoTraceConfig(capture_content=False))

        # 1. Legacy track()
        res = eco.track(
            provider="openai",
            model="gpt-4o-mini",
            prompt="Sensitive user prompt",
            response={
                "choices": [{"message": {"content": "Sensitive AI response"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            },
        )
        self.assertFalse(res.event.content_captured)
        self.assertEqual(res.event.prompt, "")
        self.assertIsNone(res.event.response)
        self.assertIsNotNone(res.event.request_hash)
        self.assertEqual(res.event.total_tokens, 15)

        # 2. @track decorator
        @track(client=eco, provider="openai", model="gpt-4o-mini")
        def ask_ai(prompt: str) -> str:
            return "Secret decorated answer"

        self.assertEqual(ask_ai("Private question"), "Secret decorated answer")
        events = eco.get_events()
        self.assertEqual(len(events), 2)
        for ev in events:
            self.assertEqual(ev.prompt, "")
            self.assertIsNone(ev.response)
            self.assertFalse(ev.content_captured)

        # 3. Trace lifecycle (including failed/incomplete traces)
        with self.assertRaises(RuntimeError):
            with eco.start_trace(name="failed_trace") as tr:
                with tr.start_span(name="llm") as sp:
                    with sp.attempt(provider="groq", model="llama-3.3-70b", prompt="Secret failure prompt") as att:
                        raise RuntimeError("Upstream failed with sk-1234567890abcdef1234567890")

        stored = eco.get_trace(tr.trace.trace_id)
        assert stored is not None
        self.assertEqual(stored.status, TelemetryStatus.ERROR.value)
        self.assertIsNone(stored.all_attempts[0].prompt)
        self.assertIsNone(stored.all_attempts[0].response)
        self.assertFalse(stored.all_attempts[0].content_captured)
        self.assertNotIn("sk-1234567890", stored.all_attempts[0].error_message or "")

    def test_issue_a_global_enabled_and_per_request_overrides(self) -> None:
        # Global enabled, per-request disabled
        eco_on = EcoTrace(config=EcoTraceConfig(capture_content=True))
        r_default = eco_on.track(
            provider="generic", model="m", prompt="hello", response="world"
        )
        self.assertTrue(r_default.event.content_captured)
        self.assertEqual(r_default.event.prompt, "hello")
        self.assertEqual(r_default.event.response, "world")

        r_off = eco_on.track(
            provider="generic",
            model="m",
            prompt="secret",
            response="secret-resp",
            capture_content=False,
        )
        self.assertFalse(r_off.event.content_captured)
        self.assertEqual(r_off.event.prompt, "")
        self.assertIsNone(r_off.event.response)

        # Global disabled + allow_capture_override=False rejects per-request capture_content=True
        eco_locked = EcoTrace(
            config=EcoTraceConfig(capture_content=False, allow_capture_override=False)
        )
        r_locked = eco_locked.track(
            provider="generic",
            model="m",
            prompt="must not persist",
            response="must not persist",
            capture_content=True,
        )
        self.assertFalse(r_locked.event.content_captured)
        self.assertEqual(r_locked.event.prompt, "")
        self.assertIsNone(r_locked.event.response)

        with eco_locked.start_trace(name="locked", capture_content=True) as tr:
            with tr.start_span(name="llm") as sp:
                sp.record_attempt(
                    provider="generic",
                    model="m",
                    prompt="blocked",
                    response="blocked",
                    capture_content=True,
                )
        stored = eco_locked.get_trace(tr.trace.trace_id)
        assert stored is not None
        self.assertIsNone(stored.all_attempts[0].prompt)
        self.assertIsNone(stored.all_attempts[0].response)

        # Disabled SDK fallback path respects capture_content=False
        eco_disabled = EcoTrace(config=EcoTraceConfig(enabled=False, capture_content=False))
        d_res = eco_disabled.track(
            provider="openai", model="gpt-4o-mini", prompt="secret", response="secret"
        )
        self.assertEqual(d_res.event.prompt, "")
        self.assertIsNone(d_res.event.response)
        self.assertFalse(d_res.event.content_captured)

    def test_issue_b_prompt_and_response_sanitization_when_capture_enabled(self) -> None:
        cfg_redact = RedactionConfig()
        cfg_redact.add_pattern(r"CUST-[0-9]{6}")
        eco = EcoTrace(
            config=EcoTraceConfig(
                capture_content=True,
                sanitize_content=True,
                redaction=cfg_redact,
            )
        )

        secret_prompt = (
            "Use OPENAI_API_KEY=sk-proj-secret1234567890abcdef1234, "
            "password=hunter2, Bearer tok_abc_999, and CUST-123456."
        )
        secret_resp = "Here is Authorization: Bearer secret_resp_xyz and gsk_abcdef1234567890abcdef12"

        res = eco.track(
            provider="openai",
            model="gpt-4o-mini",
            prompt=secret_prompt,
            response=secret_resp,
            metadata={"nested": {"api_key": "sk-1234567890abcdef1234567890", "total_tokens": 42}},
        )
        stored_prompt_text = res.event.prompt[0]["content"]
        self.assertNotIn("sk-proj-secret", stored_prompt_text)
        self.assertNotIn("hunter2", stored_prompt_text)
        self.assertNotIn("tok_abc_999", stored_prompt_text)
        self.assertNotIn("CUST-123456", stored_prompt_text)
        self.assertIn("[REDACTED]", stored_prompt_text)

        self.assertNotIn("secret_resp_xyz", res.event.response or "")
        self.assertNotIn("gsk_abcdef", res.event.response or "")
        self.assertEqual(res.event.metadata["nested"]["api_key"], "[REDACTED]")
        self.assertEqual(res.event.metadata["nested"]["total_tokens"], 42)

        # Trace path sanitization
        with eco.start_trace(name="sanitized_trace") as tr:
            with tr.start_span(name="llm") as sp:
                sp.record_attempt(
                    provider="generic",
                    model="m",
                    prompt="password: my_pw_value",
                    response="token Bearer abc123",
                )
        t_stored = eco.get_trace(tr.trace.trace_id)
        assert t_stored is not None
        att = t_stored.all_attempts[0]
        self.assertNotIn("my_pw_value", str(att.prompt))
        self.assertNotIn("abc123", att.response or "")

    def test_issue_b_false_positives_and_broken_custom_redactor_fail_safe(self) -> None:
        def exploding_redactor(_val):
            raise ValueError("custom redactor crashed")

        cfg = RedactionConfig(custom_redactor=exploding_redactor)
        eco = EcoTrace(
            config=EcoTraceConfig(
                capture_content=True,
                sanitize_content=True,
                redaction=cfg,
            )
        )
        # Non-secret normal language (contains words "password" and "tokens" without assignment)
        res = eco.track(
            provider="generic",
            model="m",
            prompt="Explain how password hashing and input tokens work, key is sk-1234567890abcdef1234567890",
            response="Password hashing uses bcrypt or argon2.",
        )
        self.assertIn("Explain how password hashing", res.event.prompt)
        self.assertNotIn("sk-1234567890", res.event.prompt)
        self.assertEqual(res.event.response, "Password hashing uses bcrypt or argon2.")

        # Explicit unsanitized opt-out preserves raw content while still redacting metadata/errors
        eco_raw = EcoTrace(
            config=EcoTraceConfig(capture_content=True, sanitize_content=False)
        )
        r_raw = eco_raw.track(
            provider="generic",
            model="m",
            prompt="raw password=keepme",
            response="raw ok",
            metadata={"api_key": "sk-1234567890abcdef1234567890"},
        )
        self.assertEqual(r_raw.event.prompt, "raw password=keepme")
        self.assertEqual(r_raw.event.metadata["api_key"], "[REDACTED]")


if __name__ == "__main__":
    unittest.main()
