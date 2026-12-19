"""Offline unit tests for pipeline.security_probe (no external HTTP traffic)."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

PIPELINE_DIR = Path(__file__).resolve().parents[1]
if str(PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(PIPELINE_DIR))

import security_probe as sp
from api_pipeline.explorer import security_agents as sa


def _obs(status=200, elapsed_ms=20.0, size=100, sha="a" * 64, sql_error=False, marker=False):
    return {
        "status": status,
        "elapsed_ms": elapsed_ms,
        "response_bytes": size,
        "response_sha256": sha,
        "sql_error_signal": sql_error,
        "marker_reflected": marker,
        "response_json_keys": [],
    }


class SecurityProbeTests(unittest.TestCase):
    def test_validate_suite_rejects_missing_oast_domain_and_bad_placeholders(self):
        oob_suite = {
            "name": "oob",
            "base_url": "https://lab.web-security-academy.net",
            "cases": [{
                "id": "c1",
                "method": "GET",
                "path": "/",
                "inject": "query.x",
                "baseline": "1",
                "probes": [{"id": "p1", "kind": "oob_dns", "value": "{{OAST_HOST}}"}],
            }],
        }
        with self.assertRaises(ValueError):
            sp.validate_suite(oob_suite, allowed_hosts=["lab.web-security-academy.net"])
        with self.assertRaises(ValueError):
            sp.validate_suite(
                oob_suite,
                allowed_hosts=["lab.web-security-academy.net"],
                oast_domain="example.com",
            )
        valid = sp.validate_suite(
            oob_suite,
            allowed_hosts=["LAB.web-security-academy.net"],
            oast_domain="abc123.oastify.com",
        )
        self.assertEqual(valid["estimated_requests"], 2)
        self.assertEqual(valid["oast_domain"], "abc123.oastify.com")

        mismatch_suite = {
            "name": "mismatch",
            "base_url": "https://lab.web-security-academy.net",
            "cases": [{
                "id": "c1",
                "method": "GET",
                "path": "/",
                "inject": "query.x",
                "baseline": "1",
                "probes": [{"id": "p1", "kind": "syntax", "value": "{{DELAY_SECONDS}}"}],
            }],
        }
        with self.assertRaises(ValueError):
            sp.validate_suite(mismatch_suite, allowed_hosts=["lab.web-security-academy.net"])

    def test_validate_suite_rejects_bool_delay_and_short_timeout(self):
        suite = {
            "name": "timing",
            "base_url": "https://lab.web-security-academy.net",
            "cases": [{
                "id": "t1",
                "method": "GET",
                "path": "/",
                "inject": "query.x",
                "baseline": "1",
                "probes": [{"id": "p1", "kind": "time_based", "delay_seconds": True, "value": "d={{DELAY_SECONDS}}"}],
            }],
        }
        with self.assertRaises(ValueError):
            sp.validate_suite(suite, allowed_hosts=["lab.web-security-academy.net"])
        suite["cases"][0]["probes"][0]["delay_seconds"] = 2
        with self.assertRaises(ValueError):
            sp.validate_suite(suite, allowed_hosts=["lab.web-security-academy.net"], timeout=2)

    def test_confirmed_boolean_oracle_initializes_confirmed_findings(self):
        suite = {
            "name": "bool",
            "base_url": "https://lab.web-security-academy.net",
            "cases": [{
                "id": "b1",
                "class": "SQL injection",
                "method": "GET",
                "path": "/filter",
                "inject": "query.category",
                "baseline": "Gifts",
                "probes": [
                    {"id": "t", "kind": "sql_true-condition", "value": "true_case"},
                    {"id": "f", "kind": "sql_false-condition", "value": "false_case"},
                ],
            }],
        }
        responses = [
            _obs(size=1000, sha="1" * 64),
            _obs(size=1005, sha="2" * 64),
            _obs(size=400, sha="3" * 64),
        ]
        with mock.patch.object(sp, "send_case", side_effect=responses):
            report = sp.run_suite(suite, allowed_hosts=["lab.web-security-academy.net"], delay=0)
        self.assertEqual(report["requests_sent"], 3)
        self.assertEqual(report["results"][0]["case_signal"], "confirmed_boolean_oracle")
        self.assertEqual(len(report["confirmed_findings"]), 1)
        self.assertEqual(report["confirmed_findings"][0]["confirmation"], "confirmed_boolean_oracle")

    def test_confirmed_time_based_and_noisy_inconclusive(self):
        suite = {
            "name": "timing",
            "base_url": "https://lab.web-security-academy.net",
            "cases": [{
                "id": "t1",
                "class": "blind timing",
                "method": "GET",
                "path": "/",
                "inject": "cookie.TrackingId",
                "baseline": "a",
                "probes": [{"id": "d1", "kind": "time_based", "delay_seconds": 2, "value": "d={{DELAY_SECONDS}}"}],
            }],
        }
        consistent = [
            _obs(elapsed_ms=50),
            _obs(elapsed_ms=45), _obs(elapsed_ms=2060),
            _obs(elapsed_ms=55), _obs(elapsed_ms=2070),
            _obs(elapsed_ms=48), _obs(elapsed_ms=2055),
        ]
        with mock.patch.object(sp, "send_case", side_effect=consistent):
            report = sp.run_suite(suite, allowed_hosts=["lab.web-security-academy.net"], delay=0, confirmations=3)
        obs = report["results"][0]["observations"][1]
        self.assertEqual(report["requests_sent"], 7)
        self.assertTrue(obs["timing_confirmed"])
        self.assertEqual(obs["candidate_signal"], "confirmed_time_based")
        self.assertEqual(report["results"][0]["case_signal"], "confirmed_time_based_injection")
        self.assertEqual(len(report["confirmed_findings"]), 1)

        noisy = [
            _obs(elapsed_ms=50),
            _obs(elapsed_ms=45), _obs(elapsed_ms=2100),
            _obs(elapsed_ms=55), _obs(elapsed_ms=60),
            _obs(elapsed_ms=50), _obs(elapsed_ms=70),
        ]
        with mock.patch.object(sp, "send_case", side_effect=noisy):
            noisy_report = sp.run_suite(suite, allowed_hosts=["lab.web-security-academy.net"], delay=0, confirmations=3)
        self.assertFalse(noisy_report["results"][0]["observations"][1]["timing_confirmed"])
        self.assertEqual(noisy_report["confirmed_findings"], [])

    def test_confirmed_database_error_ignores_baseline_error(self):
        suite = {
            "name": "err",
            "base_url": "https://lab.web-security-academy.net",
            "cases": [{
                "id": "e1",
                "class": "SQL injection",
                "method": "GET",
                "path": "/",
                "inject": "query.id",
                "baseline": "1",
                "probes": [{"id": "s1", "kind": "sql_syntax", "value": "probe"}],
            }],
        }
        with mock.patch.object(sp, "send_case", side_effect=[_obs(sql_error=False), _obs(sql_error=True, status=500, sha="b" * 64)]):
            report = sp.run_suite(suite, allowed_hosts=["lab.web-security-academy.net"], delay=0)
        self.assertEqual(report["results"][0]["case_signal"], "confirmed_database_error")
        self.assertEqual(len(report["confirmed_findings"]), 1)

        with mock.patch.object(sp, "send_case", side_effect=[_obs(sql_error=True), _obs(sql_error=True)]):
            baseline_err = sp.run_suite(suite, allowed_hosts=["lab.web-security-academy.net"], delay=0)
        self.assertEqual(baseline_err["results"][0]["case_signal"], "no_signal")
        self.assertEqual(baseline_err["confirmed_findings"], [])

    def test_oob_dns_correlation_preserves_existing_findings_and_deduplicates(self):
        suite = {
            "name": "mixed",
            "base_url": "https://lab.web-security-academy.net",
            "cases": [
                {
                    "id": "e1",
                    "class": "SQL injection",
                    "method": "GET",
                    "path": "/",
                    "inject": "query.id",
                    "baseline": "1",
                    "probes": [{"id": "s1", "kind": "sql_syntax", "value": "probe"}],
                },
                {
                    "id": "o1",
                    "class": "OS command injection, OOB DNS",
                    "method": "GET",
                    "path": "/",
                    "inject": "query.x",
                    "baseline": "1",
                    "probes": [{"id": "dns1", "kind": "oob_dns", "value": "{{OAST_HOST}}"}],
                },
            ],
        }
        with mock.patch.object(sp, "send_case", side_effect=[
            _obs(sql_error=False), _obs(sql_error=True, status=500, sha="b" * 64),
            _obs(), _obs(),
        ]):
            report = sp.run_suite(
                suite,
                allowed_hosts=["lab.web-security-academy.net"],
                oast_domain="abc123.oastify.com",
                delay=0,
            )
        token = report["results"][1]["observations"][1]["oast_token"]
        self.assertEqual(report["results"][1]["case_signal"], "oast_confirmation_pending")
        self.assertEqual(len(report["confirmed_findings"]), 1)

        events = [
            {"protocol": "HTTP", "hostname": f"{token}.abc123.oastify.com"},
            {"protocol": "DNS", "hostname": f"{token}.abc123.oastify.com."},
            {"protocol": "DNS", "hostname": "wrongtoken.abc123.oastify.com"},
        ]
        updated = sp.correlate_oast_events(report, events)
        self.assertEqual(updated["results"][1]["case_signal"], "confirmed_oob_dns_callback")
        self.assertEqual(len(updated["confirmed_findings"]), 2)
        self.assertEqual(updated["oast_correlation"]["newly_confirmed"], 1)
        self.assertFalse(updated["oast_correlation"]["raw_event_data_saved"])

        updated_again = sp.correlate_oast_events(updated, events)
        self.assertEqual(len(updated_again["confirmed_findings"]), 2)
        self.assertEqual(updated_again["oast_correlation"]["newly_confirmed"], 0)

    def test_cookie_injection_rejects_crlf_and_semicolon(self):
        case = {"method": "GET", "path": "/", "headers": {"Cookie": "a=1"}, "inject": "cookie.TrackingId"}
        with self.assertRaises(ValueError):
            sp.send_case("https://lab.web-security-academy.net", case, "x;evil=1", 5, "m")
        with self.assertRaises(ValueError):
            sp.send_case("https://lab.web-security-academy.net", case, "x\r\nX-Injected: 1", 5, "m")

    def test_agent_loop_receives_timing_and_oast_metadata_and_case_insensitive_host(self):
        suite = {
            "name": "agent-timing",
            "base_url": "https://LAB.web-security-academy.net",
            "cases": [{
                "id": "t1",
                "class": "time-based",
                "method": "GET",
                "path": "/",
                "inject": "query.x",
                "baseline": "1",
                "probes": [{"id": "d1", "kind": "time_based", "delay_seconds": 2, "value": "d={{DELAY_SECONDS}}"}],
            }],
        }
        seen = []

        def fake_call(llm, system, payload):
            seen.append((llm["role"], payload))
            if llm["role"] == "request":
                return {"probe_id": "d1", "reason": "Run bounded timing check."}
            return {"assessment": "candidate", "next_probe_id": None, "recommended_adjustment": "Stop after timing oracle."}

        def fake_audit(llm, payload):
            seen.append((llm["role"], payload))
            return {"decision": "approve", "reason": "Within bounds."}

        llms = {
            "request": {"role": "request"},
            "response": {"role": "response"},
            "audit": {"role": "audit"},
        }
        responses = [
            _obs(elapsed_ms=30),
            _obs(elapsed_ms=30), _obs(elapsed_ms=2050),
            _obs(elapsed_ms=35), _obs(elapsed_ms=2060),
            _obs(elapsed_ms=28), _obs(elapsed_ms=2045),
        ]
        with mock.patch.object(sp, "send_case", side_effect=responses), \
             mock.patch.object(sp, "call_agent", side_effect=fake_call), \
             mock.patch.object(sp, "audit_probe", side_effect=fake_audit):
            report = sp.run_suite(
                suite, allowed_hosts=["lab.web-security-academy.net"],
                delay=0, confirmations=3, agent_llms=llms, enable_triage=False,
            )
        self.assertEqual(len(report["confirmed_findings"]), 1)
        audit_before_probe = [p for r, p in seen if r == "audit" and p.get("probe_id") == "d1"][0]
        self.assertTrue(audit_before_probe["allowed_host"])
        self.assertEqual(audit_before_probe["delay_seconds"], 2)
        self.assertEqual(audit_before_probe["confirmations"], 3)
        resp_payload = [p for r, p in seen if r == "response"][0]
        self.assertTrue(resp_payload["probe"]["timing_confirmed"])
        self.assertIn("timing_control_median_ms", resp_payload["probe"])
        self.assertIn("timing_delta_median_ms", resp_payload["probe"])

    def test_triage_priority_and_audit_override_possible_fn(self):
        suite = {
            "name": "triage-suite",
            "base_url": "https://lab.web-security-academy.net",
            "cases": [
                {
                    "id": "low-skip",
                    "class": "SQL injection",
                    "method": "GET",
                    "path": "/health",
                    "inject": "query.x",
                    "baseline": "1",
                    "probes": [{"id": "p1", "kind": "sql_syntax", "value": "a"}],
                },
                {
                    "id": "override-skip",
                    "class": "SQL injection",
                    "method": "GET",
                    "path": "/search",
                    "inject": "query.q",
                    "baseline": "book",
                    "probes": [{"id": "p2", "kind": "sql_syntax", "value": "b"}],
                },
                {
                    "id": "high-test",
                    "class": "SQL injection",
                    "method": "GET",
                    "path": "/filter",
                    "inject": "query.category",
                    "baseline": "Gifts",
                    "probes": [{"id": "p3", "kind": "sql_syntax", "value": "c"}],
                },
            ],
        }
        llms = {
            "request": {"role": "request"},
            "response": {"role": "response"},
            "audit": {"role": "audit"},
        }
        triage_seen = []

        def fake_call(llm, system, payload):
            if system == sa.REQUEST_TRIAGE_PROMPT:
                triage_seen.append(payload)
                return {
                    "decisions": [
                        {"case_id": "low-skip", "decision": "skip", "priority": "low", "suspected_classes": [], "reason": "Static health check."},
                        {"case_id": "override-skip", "decision": "skip", "priority": "medium", "suspected_classes": ["sql_syntax"], "reason": "Uncertain search handler."},
                        {"case_id": "high-test", "decision": "test", "priority": "high", "suspected_classes": ["sql_syntax"], "reason": "Category filter parameter."},
                    ]
                }
            if llm["role"] == "request":
                return {"probe_id": payload["remaining_probe_ids"][0], "reason": "Test triaged probe."}
            return {"assessment": "no_signal", "next_probe_id": None, "recommended_adjustment": "Done."}

        def fake_audit_triage(llm, payload):
            if payload["case_id"] == "override-skip":
                return {"decision": "block", "quality_flag": "possible_fn", "reason": "Search input should be tested."}
            return {"decision": "approve", "quality_flag": "none", "reason": "Health check skip acceptable."}

        def fake_audit_probe(llm, payload):
            return {"decision": "approve", "quality_flag": "none", "reason": "Within scope."}

        with mock.patch.object(sp, "send_case", return_value=_obs()), \
             mock.patch.object(sp, "call_agent", side_effect=fake_call), \
             mock.patch.object(sa, "call_agent", side_effect=fake_call), \
             mock.patch.object(sp, "audit_triage", side_effect=fake_audit_triage), \
             mock.patch.object(sp, "audit_probe", side_effect=fake_audit_probe):
            report = sp.run_suite(suite, allowed_hosts=["lab.web-security-academy.net"], delay=0, agent_llms=llms)

        self.assertEqual(len(triage_seen), 1)
        self.assertNotIn("value", str(triage_seen[0]))
        ordered_ids = [item["case_id"] for item in report["results"]]
        self.assertEqual(ordered_ids, ["high-test", "override-skip", "low-skip"])
        by_id = {item["case_id"]: item for item in report["results"]}
        self.assertEqual(by_id["low-skip"]["status"], "skipped_by_triage")
        self.assertEqual(by_id["override-skip"]["status"], "completed")
        self.assertTrue(by_id["override-skip"]["triage"]["override_by_audit"])
        self.assertEqual(by_id["override-skip"]["audit_quality_flags"][0]["quality_flag"], "possible_fn")
        self.assertEqual(by_id["high-test"]["not_tested_classes"], ["time_based", "oob_dns"])

    def test_baseline_stabilization_prevents_dynamic_boolean_fp(self):
        suite = {
            "name": "dynamic-bool",
            "base_url": "https://lab.web-security-academy.net",
            "cases": [{
                "id": "d1",
                "class": "SQL injection",
                "method": "GET",
                "path": "/filter",
                "inject": "query.category",
                "baseline": "Gifts",
                "probes": [
                    {"id": "t", "kind": "sql_true-condition", "value": "true_case"},
                    {"id": "f", "kind": "sql_false-condition", "value": "false_case"},
                ],
            }],
        }
        responses = [
            _obs(size=1000, sha="1" * 64),
            _obs(size=1200, sha="2" * 64),
            _obs(size=1000, sha="3" * 64),
            _obs(size=400, sha="4" * 64),
        ]
        with mock.patch.object(sp, "send_case", side_effect=responses):
            report = sp.run_suite(
                suite, allowed_hosts=["lab.web-security-academy.net"],
                delay=0, baseline_samples=2,
            )
        case_res = report["results"][0]
        self.assertFalse(case_res["baseline_stable"])
        self.assertIn("dynamic_baseline_noise", case_res["inconclusive_reasons"])
        self.assertEqual(case_res["case_signal"], "candidate_response_differential")
        self.assertEqual(report["confirmed_findings"], [])

    def test_response_suggested_probe_id_and_quality_flags(self):
        suite = {
            "name": "suggested-order",
            "base_url": "https://lab.web-security-academy.net",
            "cases": [{
                "id": "s1",
                "class": "SQL injection",
                "method": "GET",
                "path": "/filter",
                "inject": "query.category",
                "baseline": "Gifts",
                "probes": [
                    {"id": "p1", "kind": "sql_syntax", "value": "a"},
                    {"id": "p2", "kind": "sql_syntax", "value": "b"},
                    {"id": "p3", "kind": "sql_syntax", "value": "c"},
                ],
            }],
        }
        llms = {
            "request": {"role": "request"},
            "response": {"role": "response"},
            "audit": {"role": "audit"},
        }
        req_payloads = []
        step = {"count": 0}

        def fake_call(llm, system, payload):
            if llm["role"] == "request":
                req_payloads.append(payload)
                suggested = payload.get("response_agent_suggested_probe_id")
                return {"probe_id": suggested or payload["remaining_probe_ids"][0], "reason": "Follow feedback."}
            step["count"] += 1
            if step["count"] == 1:
                return {"assessment": "inconclusive", "next_probe_id": "p3", "recommended_adjustment": "Try p3 next."}
            return {"assessment": "no_signal", "next_probe_id": None, "recommended_adjustment": "Stop."}

        def fake_audit(llm, system, payload):
            if payload.get("stage") == "after_response" and payload.get("response_status") == 400:
                return {"decision": "approve", "quality_flag": "validation_blocked", "reason": "Rejected by validator."}
            return {"decision": "approve", "reason": "Legacy 2-field schema ok."}

        with mock.patch.object(sp, "send_case", side_effect=[_obs(), _obs(status=400, sha="b" * 64), _obs()]), \
             mock.patch.object(sp, "call_agent", side_effect=fake_call), \
             mock.patch.object(sa, "call_agent", side_effect=fake_audit):
            report = sp.run_suite(
                suite, allowed_hosts=["lab.web-security-academy.net"],
                delay=0, agent_llms=llms, enable_triage=False,
            )

        self.assertEqual(req_payloads[1]["response_agent_suggested_probe_id"], "p3")
        case_res = report["results"][0]
        self.assertEqual(case_res["stop_reason"], "response_agent_stopped")
        self.assertIn("validation_status_400", case_res["inconclusive_reasons"])
        self.assertEqual(case_res["audit_quality_flags"][0]["quality_flag"], "validation_blocked")

    def test_anti_loop_stagnation_auth_budget_and_circuit_breaker(self):
        stagnant_suite = {
            "name": "stagnant",
            "base_url": "https://lab.web-security-academy.net",
            "cases": [{
                "id": "st1",
                "method": "GET",
                "path": "/",
                "inject": "query.x",
                "baseline": "1",
                "probes": [
                    {"id": "p1", "kind": "syntax", "value": "a"},
                    {"id": "p2", "kind": "syntax", "value": "b"},
                    {"id": "p3", "kind": "syntax", "value": "c"},
                ],
            }],
        }
        with mock.patch.object(sp, "send_case", return_value=_obs()):
            res = sp.run_suite(stagnant_suite, allowed_hosts=["lab.web-security-academy.net"], delay=0, max_stagnant_steps=2)
        self.assertEqual(res["requests_sent"], 3)
        self.assertEqual(res["results"][0]["stop_reason"], "stagnation_detected")
        self.assertIn("stagnation_detected", res["results"][0]["inconclusive_reasons"])

        with mock.patch.object(sp, "send_case", return_value=_obs()):
            budget_res = sp.run_suite(stagnant_suite, allowed_hosts=["lab.web-security-academy.net"], delay=0, max_requests_per_case=2)
        self.assertEqual(budget_res["requests_sent"], 2)
        self.assertEqual(budget_res["results"][0]["stop_reason"], "max_requests_per_case_reached")

        with mock.patch.object(sp, "send_case", side_effect=[_obs(), _obs(status=429, sha="c" * 64), _obs()]):
            rate_res = sp.run_suite(stagnant_suite, allowed_hosts=["lab.web-security-academy.net"], delay=0)
        self.assertEqual(rate_res["requests_sent"], 2)
        self.assertEqual(rate_res["results"][0]["stop_reason"], "auth_or_rate_limit_stop")
        self.assertIn("rate_limited_429", rate_res["results"][0]["inconclusive_reasons"])

        two_cases = {
            "name": "cb",
            "base_url": "https://lab.web-security-academy.net",
            "cases": [
                {"id": "c1", "method": "GET", "path": "/a", "inject": "query.x", "baseline": "1", "probes": [{"id": "p1", "kind": "syntax", "value": "a"}]},
                {"id": "c2", "method": "GET", "path": "/b", "inject": "query.x", "baseline": "1", "probes": [{"id": "p2", "kind": "syntax", "value": "b"}]},
            ],
        }
        with mock.patch.object(sp, "send_case", side_effect=RuntimeError("Request timed out")):
            cb_res = sp.run_suite(two_cases, allowed_hosts=["lab.web-security-academy.net"], delay=0, max_consecutive_errors=1)
        self.assertEqual(cb_res["stopped_reason"], "circuit_breaker_open")
        self.assertEqual(cb_res["results"][0]["status"], "error_aborted")
        self.assertEqual(cb_res["results"][1]["status"], "skipped_circuit_breaker_open")


if __name__ == "__main__":
    unittest.main()
