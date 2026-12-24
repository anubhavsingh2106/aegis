import json

import pytest

from aegis import cli

TEST_SECRET = "aegis-test-secret-key-12345678901234567890"


def sample_report():
    return {
        "changed_functions": [{"id": "f1"}],
        "potentially_affected_callers": [
            {"id": "f2"},
            {"id": "f3"},
        ],
    }


def test_analysis_only_skips_verification(tmp_path, monkeypatch):
    output = tmp_path / "report.json"

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis",
            "demo",
            "--base",
            "base123",
            "--verify-mode",
            "analysis-only",
            "--output",
            str(output),
        ],
    )

    monkeypatch.setattr(
        cli,
        "analyze_impact",
        lambda *args: sample_report(),
    )

    def fail_if_called(*args, **kwargs):
        pytest.fail("Verification must not run in analysis-only mode")

    monkeypatch.setattr(cli, "compare_revisions", fail_if_called)

    cli.main()

    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["verification"]["status"] == "verification_skipped"


def test_native_mode_requires_trust(monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis",
            "demo",
            "--base",
            "base123",
            "--verify-mode",
            "native",
        ],
    )

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 2


def test_docker_remains_default(tmp_path, monkeypatch):
    output = tmp_path / "report.json"

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis",
            "demo",
            "--base",
            "base123",
            "--verify",
            "--output",
            str(output),
        ],
    )

    monkeypatch.setattr(
        cli,
        "analyze_impact",
        lambda *args: sample_report(),
    )

    def fake_compare(repo, base, **kwargs):
        assert kwargs["mode"] == "docker"
        return {
            "status": "inconclusive",
            "regression_detected": False,
        }

    monkeypatch.setattr(cli, "compare_revisions", fake_compare)

    cli.main()

    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["verification"]["status"] == "inconclusive"


def test_native_mode_passes_explicit_trust(tmp_path, monkeypatch):
    output = tmp_path / "report.json"

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis",
            "demo",
            "--base",
            "base123",
            "--verify-mode",
            "native",
            "--trust-repo",
            "--output",
            str(output),
        ],
    )

    monkeypatch.setattr(
        cli,
        "analyze_impact",
        lambda *args: sample_report(),
    )

    def fake_compare(repo, base, **kwargs):
        assert kwargs["mode"] == "native"
        assert kwargs["trusted_repository"] is True
        assert kwargs["native_runner"] is not None
        return {
            "status": "inconclusive",
            "regression_detected": False,
        }

    monkeypatch.setattr(cli, "compare_revisions", fake_compare)

    cli.main()

    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["verification"]["status"] == "inconclusive"


def test_inspect_context_adds_preview_to_report(tmp_path, monkeypatch):
    output = tmp_path / "report.json"

    report_data = {
        "repository": "demo",
        "base_revision": "base123",
        "head_revision": "head123",
        "changed_functions": [
            {
                "id": "f1",
                "file": "app.py",
                "name": "login",
                "source": 'API_KEY = "secret123"',
            }
        ],
        "potentially_affected_callers": [],
        "candidate_tests": [],
    }

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis",
            "demo",
            "--base",
            "base123",
            "--inspect-context",
            "--output",
            str(output),
        ],
    )

    monkeypatch.setattr(
        cli,
        "analyze_impact",
        lambda *args: report_data,
    )

    cli.main()

    result = json.loads(output.read_text(encoding="utf-8"))

    assert "context_package" in result
    assert "outbound_preview" in result
    assert len(result["context_package"]["snippets"]) == 1


def test_inspect_context_redacts_secrets_in_report(
    tmp_path,
    monkeypatch,
):
    output = tmp_path / "report.json"

    report_data = {
        "repository": "demo",
        "base_revision": "base123",
        "head_revision": "head123",
        "changed_functions": [
            {
                "id": "f1",
                "file": "app.py",
                "name": "login",
                "source": 'API_KEY = "secret123"',
            }
        ],
        "potentially_affected_callers": [],
        "candidate_tests": [],
    }

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis",
            "demo",
            "--base",
            "base123",
            "--inspect-context",
            "--output",
            str(output),
        ],
    )

    monkeypatch.setattr(
        cli,
        "analyze_impact",
        lambda *args: report_data,
    )

    cli.main()

    result = json.loads(output.read_text(encoding="utf-8"))

    preview_source = result["outbound_preview"]["payload"]["snippets"][0]["source"]

    assert "secret123" not in preview_source
    assert "[REDACTED]" in preview_source


def test_inspect_context_does_not_send_data(tmp_path, monkeypatch):
    output = tmp_path / "report.json"

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis",
            "demo",
            "--base",
            "base123",
            "--inspect-context",
            "--output",
            str(output),
        ],
    )

    monkeypatch.setattr(
        cli,
        "analyze_impact",
        lambda *args: sample_report(),
    )

    cli.main()

    result = json.loads(output.read_text(encoding="utf-8"))
    preview = result["outbound_preview"]

    assert preview["approved"] is False
    assert preview["send_enabled"] is False
    assert preview["network_requests"] == 0
    assert preview["approval_required"] is True


def test_cli_creates_signed_approval_after_explicit_confirmation(
    tmp_path,
    monkeypatch,
):
    output = tmp_path / "report.json"
    approval_output = tmp_path / "approval.json"

    monkeypatch.setenv("AEGIS_APPROVAL_SECRET", TEST_SECRET)

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis",
            "demo",
            "--base",
            "base123",
            "--inspect-context",
            "--approve-context",
            "--output",
            str(output),
            "--approval-output",
            str(approval_output),
        ],
    )

    monkeypatch.setattr(
        cli,
        "analyze_impact",
        lambda *args: sample_report(),
    )

    monkeypatch.setattr(
        "builtins.input",
        lambda prompt: "APPROVE",
    )

    cli.main()

    report = json.loads(output.read_text(encoding="utf-8"))
    approval = json.loads(approval_output.read_text(encoding="utf-8"))

    assert report["outbound_preview"]["approved"] is False
    assert approval["approved"] is True
    assert approval["approval_version"] == 2
    assert approval["approval_id"]
    assert approval["signature"]
    assert approval["payload_sha256"] == report["outbound_preview"]["payload_sha256"]


def test_cli_does_not_create_approval_without_confirmation(
    tmp_path,
    monkeypatch,
):
    output = tmp_path / "report.json"
    approval_output = tmp_path / "approval.json"

    monkeypatch.setenv("AEGIS_APPROVAL_SECRET", TEST_SECRET)

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis",
            "demo",
            "--base",
            "base123",
            "--inspect-context",
            "--approve-context",
            "--output",
            str(output),
            "--approval-output",
            str(approval_output),
        ],
    )

    monkeypatch.setattr(
        cli,
        "analyze_impact",
        lambda *args: sample_report(),
    )

    monkeypatch.setattr(
        "builtins.input",
        lambda prompt: "NO",
    )

    cli.main()

    assert output.exists()
    assert not approval_output.exists()


def test_inspect_context_binds_provider_identity(
    tmp_path,
    monkeypatch,
):
    output = tmp_path / "report.json"

    monkeypatch.setenv("AEGIS_AI_PROVIDER", "ollama")
    monkeypatch.setenv("AEGIS_AI_MODEL", "qwen2.5-coder:7b")
    monkeypatch.setenv(
        "AEGIS_AI_BASE_URL",
        "http://localhost:11434/",
    )

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis",
            "demo",
            "--base",
            "base123",
            "--inspect-context",
            "--output",
            str(output),
        ],
    )

    monkeypatch.setattr(
        cli,
        "analyze_impact",
        lambda *args: sample_report(),
    )

    cli.main()

    report = json.loads(output.read_text(encoding="utf-8"))
    preview = report["outbound_preview"]

    assert preview["payload"]["provider_identity"] == {
        "provider": "ollama",
        "model": "qwen2.5-coder:7b",
        "base_url": "http://localhost:11434",
    }

    assert preview["destination"] == "http://localhost:11434"
    assert preview["network_requests"] == 0


def test_inspect_context_rejects_cloud_provider_without_api_key(
    tmp_path,
    monkeypatch,
):
    output = tmp_path / "report.json"

    monkeypatch.setenv(
        "AEGIS_AI_PROVIDER",
        "openai-compatible",
    )
    monkeypatch.setenv(
        "AEGIS_AI_MODEL",
        "test-model",
    )
    monkeypatch.setenv(
        "AEGIS_AI_BASE_URL",
        "https://api.example.com/v1",
    )
    monkeypatch.delenv("AEGIS_AI_API_KEY", raising=False)

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis",
            "demo",
            "--base",
            "base123",
            "--inspect-context",
            "--output",
            str(output),
        ],
    )

    monkeypatch.setattr(
        cli,
        "analyze_impact",
        lambda *args: sample_report(),
    )

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 1
    assert not output.exists()


def test_cli_rejects_missing_signing_secret(
    tmp_path,
    monkeypatch,
):
    output = tmp_path / "report.json"
    approval_output = tmp_path / "approval.json"

    monkeypatch.delenv("AEGIS_APPROVAL_SECRET", raising=False)

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis",
            "demo",
            "--base",
            "base123",
            "--inspect-context",
            "--approve-context",
            "--output",
            str(output),
            "--approval-output",
            str(approval_output),
        ],
    )
    monkeypatch.setattr(
        cli,
        "analyze_impact",
        lambda *args: sample_report(),
    )
    monkeypatch.setattr(
        "builtins.input",
        lambda prompt: "APPROVE",
    )

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 1
    assert not approval_output.exists()


def test_cli_validates_hypotheses_without_verification(
    tmp_path,
    monkeypatch,
):
    output = tmp_path / "report.json"
    hypotheses_file = tmp_path / "hypotheses.json"

    test_id = "tests/test_app.py::test_checkout"

    report_data = {
        "changed_functions": [
            {"id": "f1", "name": "calculate_total"},
        ],
        "potentially_affected_callers": [
            {"id": "f2", "name": "checkout"},
        ],
        "candidate_tests": [
            {
                "id": "tests/test_app.py:test_checkout:4",
                "pytest_node_id": test_id,
            },
        ],
    }

    hypothesis_data = [
        {
            "hypothesis": "Checkout may calculate incorrect totals.",
            "changed_function": "f1",
            "affected_function": "f2",
            "potential_impact": "Incorrect checkout totals.",
            "evidence": [
                "Changed function: f1",
                "Affected caller: f2",
            ],
            "validation_tests": [test_id],
            "status": "unverified",
        }
    ]

    hypotheses_file.write_text(
        json.dumps(hypothesis_data),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis",
            "demo",
            "--base",
            "base123",
            "--hypotheses-file",
            str(hypotheses_file),
            "--output",
            str(output),
        ],
    )

    monkeypatch.setattr(
        cli,
        "analyze_impact",
        lambda *args: report_data,
    )

    def fail_if_called(*args, **kwargs):
        pytest.fail("Verification must not run")

    monkeypatch.setattr(
        cli,
        "compare_revisions",
        fail_if_called,
    )

    cli.main()

    result = json.loads(output.read_text(encoding="utf-8"))

    hypothesis_report = result["hypotheses"]

    assert hypothesis_report["total"] == 1
    assert hypothesis_report["valid"] == []
    assert len(hypothesis_report["unresolved"]) == 1
    assert hypothesis_report["invalid"] == []
    assert hypothesis_report["unresolved"][0]["warnings"]
    assert hypothesis_report["regression_confirmed"] is False
    assert result.get("regression_analysis") is None


def test_cli_rejects_malformed_hypotheses_json(
    tmp_path,
    monkeypatch,
):
    output = tmp_path / "report.json"
    hypotheses_file = tmp_path / "hypotheses.json"

    hypotheses_file.write_text(
        '{"hypothesis": invalid json}',
        encoding="utf-8",
    )

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis",
            "demo",
            "--base",
            "base123",
            "--hypotheses-file",
            str(hypotheses_file),
            "--output",
            str(output),
        ],
    )

    monkeypatch.setattr(
        cli,
        "analyze_impact",
        lambda *args: sample_report(),
    )

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 1
    assert not output.exists()


def test_cli_rejects_non_list_hypotheses_data(
    tmp_path,
    monkeypatch,
):
    output = tmp_path / "report.json"
    hypotheses_file = tmp_path / "hypotheses.json"

    hypotheses_file.write_text(
        json.dumps({"hypothesis": "Invalid structure"}),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis",
            "demo",
            "--base",
            "base123",
            "--hypotheses-file",
            str(hypotheses_file),
            "--output",
            str(output),
        ],
    )

    monkeypatch.setattr(
        cli,
        "analyze_impact",
        lambda *args: sample_report(),
    )

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 1
    assert not output.exists()


def test_cli_rejects_malformed_hypothesis_entry(
    tmp_path,
    monkeypatch,
):
    output = tmp_path / "report.json"
    hypotheses_file = tmp_path / "hypotheses.json"

    hypotheses_file.write_text(
        json.dumps([{"hypothesis": "Missing required fields"}]),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis",
            "demo",
            "--base",
            "base123",
            "--hypotheses-file",
            str(hypotheses_file),
            "--output",
            str(output),
        ],
    )

    monkeypatch.setattr(
        cli,
        "analyze_impact",
        lambda *args: sample_report(),
    )

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 1
    assert not output.exists()


def test_cli_rejects_same_hypotheses_input_and_output_path(
    tmp_path,
    monkeypatch,
):
    hypotheses_file = tmp_path / "hypotheses.json"

    hypotheses_file.write_text(
        json.dumps([]),
        encoding="utf-8",
    )

    original_content = hypotheses_file.read_text(encoding="utf-8")

    monkeypatch.setattr(
        "sys.argv",
        [
            "aegis",
            "demo",
            "--base",
            "base123",
            "--hypotheses-file",
            str(hypotheses_file),
            "--output",
            str(hypotheses_file),
        ],
    )

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == 2
    assert hypotheses_file.read_text(encoding="utf-8") == original_content
