from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentic_actions_guard.cli import main
from agentic_actions_guard.scanner import ScanError, scan


RISKY_WORKFLOW = """name: Review PR with Claude
on:
  pull_request_target:
jobs:
  review:
    permissions:
      contents: write
    runs-on: ubuntu-latest
    env:
      API_KEY: ${{ secrets.REVIEW_KEY }}
    steps:
      - name: Run Claude agent
        uses: vendor/claude-agent-action@v1
        with:
          prompt: "Review this contribution: ${{ github.event.pull_request.body }}"
"""


def test_detects_untrusted_input_secrets_target_and_write_scope(tmp_path: Path):
    workflow = tmp_path / "review.yml"
    workflow.write_text(RISKY_WORKFLOW, encoding="utf-8")

    findings = scan(workflow)
    rules = {item["rule_id"] for item in findings}

    assert rules == {
        "AGENT_UNTRUSTED_EVENT_INPUT",
        "AGENT_SECRET_REFERENCE",
        "AGENT_ON_PULL_REQUEST_TARGET",
        "AGENT_WITH_WRITE_PERMISSION",
    }
    secret_finding = next(item for item in findings if item["rule_id"] == "AGENT_SECRET_REFERENCE")
    assert "REVIEW_KEY" not in secret_finding["evidence"]


def test_safe_read_only_agent_workflow_has_no_findings(tmp_path: Path):
    workflow = tmp_path / "safe.yaml"
    workflow.write_text("""name: Review
on: pull_request
permissions:
  contents: read
jobs:
  review:
    steps:
      - name: Run Claude agent
        uses: vendor/claude-agent-action@v1
        with:
          prompt: Review the checked-out code for style issues.
""", encoding="utf-8")

    assert scan(workflow) == []


@pytest.mark.parametrize(
    "expression",
    [
        "${{ format('inputs.task') }}",
        "${{ format('github.event.issue.body') }}",
        "${{ format('}} inputs.task') }}",
        "${{ format('it''s }} inputs.task') }}",
        "${{ steps.inputs.outputs.value }}",
        "${{ steps . inputs.outputs.value }}",
        "${{ steps['inputs'].outputs.value }}",
        "${{ needs['inputs'].outputs.result }}",
        "${{ steps.outputs.github.event.issue.title }}",
        "${{ steps.outputs . github . event . issue . title }}",
        "${{ toJSON(steps.outputs.github.event) }}",
    ],
)
def test_ignores_context_like_text_in_expression_strings_and_other_namespaces(
    tmp_path: Path, expression: str
):
    workflow = tmp_path / "literal-context.yml"
    workflow.write_text(
        f"""name: Review
on: pull_request
permissions:
  contents: read
jobs:
  review:
    steps:
      - name: Run agent
        uses: vendor/claude-agent-action@v1
        with:
          prompt: \"{expression}\"
""",
        encoding="utf-8",
    )

    assert not any(item["rule_id"] == "AGENT_UNTRUSTED_EVENT_INPUT" for item in scan(workflow))


def test_detects_secret_reference_with_index_syntax_without_exposing_name(tmp_path: Path):
    workflow = tmp_path / "indexed-secret.yml"
    workflow.write_text("""name: Review
on: pull_request
permissions:
  contents: read
jobs:
  review:
    steps:
      - name: Run Claude agent
        uses: vendor/claude-agent-action@v1
        with:
          token: "${{ secrets['REVIEW_KEY'] }}"
""", encoding="utf-8")

    findings = scan(workflow)

    secret_finding = next(item for item in findings if item["rule_id"] == "AGENT_SECRET_REFERENCE")
    assert "REVIEW_KEY" not in secret_finding["evidence"]


@pytest.mark.parametrize("expression", ["${{ github.token }}", "${{ github['token'] }}"])
def test_detects_github_token_reference_without_echoing_expression(tmp_path: Path, expression: str):
    workflow = tmp_path / "github-token.yml"
    workflow.write_text(
        f"""name: Review
on: pull_request
permissions:
  contents: read
jobs:
  review:
    steps:
      - name: Run Claude agent
        uses: vendor/claude-agent-action@v1
        with:
          token: \"{expression}\"
""",
        encoding="utf-8",
    )

    findings = scan(workflow)

    token_finding = next(item for item in findings if item["rule_id"] == "AGENT_SECRET_REFERENCE")
    assert expression not in token_finding["evidence"]


@pytest.mark.parametrize("env_scope", ["workflow", "job", "step"])
def test_detects_github_token_in_effective_environment(tmp_path: Path, env_scope: str):
    workflow_env = "env:\n  GITHUB_TOKEN: ${{ github.token }}\n" if env_scope == "workflow" else ""
    job_env = "    env:\n      GITHUB_TOKEN: ${{ github.token }}\n" if env_scope == "job" else ""
    step_env = "        env:\n          GITHUB_TOKEN: ${{ github.token }}\n" if env_scope == "step" else ""
    workflow = tmp_path / f"{env_scope}-github-token.yml"
    workflow.write_text(
        f"""name: Review
on: pull_request
permissions:
  contents: read
{workflow_env}jobs:
  review:
{job_env}    steps:
      - name: Run Claude agent
        uses: vendor/claude-agent-action@v1
{step_env}        with:
          prompt: Review the checked-out code.
""",
        encoding="utf-8",
    )

    findings = scan(workflow)

    assert any(item["rule_id"] == "AGENT_SECRET_REFERENCE" for item in findings)


def test_detects_workflow_run_payload_as_untrusted_input(tmp_path: Path):
    workflow = tmp_path / "workflow-run.yml"
    expression = "${{ github.event.workflow_run.head_branch }}"
    workflow.write_text(
        f"""name: Review
on: workflow_run
permissions:
  contents: read
jobs:
  review:
    steps:
      - name: Run agent
        uses: vendor/claude-agent-action@v1
        with:
          prompt: "Review run: {expression}"
""",
        encoding="utf-8",
    )

    findings = scan(workflow)

    event_finding = next(item for item in findings if item["rule_id"] == "AGENT_UNTRUSTED_EVENT_INPUT")
    assert event_finding["evidence"] in expression


def test_detects_push_commit_message_as_untrusted_input(tmp_path: Path):
    workflow = tmp_path / "push-commit.yml"
    expression = "${{ github.event.commits[0].message }}"
    workflow.write_text(
        f"""name: Summarize push
on: push
permissions:
  contents: read
jobs:
  review:
    steps:
      - name: Run agent
        uses: vendor/claude-agent-action@v1
        with:
          prompt: \"Summarize: {expression}\"
""",
        encoding="utf-8",
    )

    findings = scan(workflow)

    event_finding = next(item for item in findings if item["rule_id"] == "AGENT_UNTRUSTED_EVENT_INPUT")
    assert "github.event.commits" in event_finding["evidence"]


@pytest.mark.parametrize(
    "expression",
    [
        "${{ github.event['pull_request']['body'] }}",
        "${{ github['event']['pull_request']['body'] }}",
        "${{ github['event']['commits'][0]['message'] }}",
        "${{ toJSON(github['event']) }}",
        "${{ toJSON(github.event.issue.body) }}",
        "${{ toJSON(github['event']['pull_request']['body']) }}",
        "${{ toJSON(github.event.issue.body || 'N/A') }}",
        "${{ format('Review: {0}', github.event.pull_request.body) }}",
        "${{ github.event.inputs.task }}",
        "${{ github.event.client_payload.message }}",
        "${{ inputs.task }}",
        "${{ inputs['task'] }}",
        "${{ toJSON(inputs) }}",
        "${{ format('}} prompt: {0}', inputs.task) }}",
        "${{ format('it''s }} prompt: {0}', inputs.task) }}",
    ],
)
def test_detects_untrusted_event_and_workflow_input_references(tmp_path: Path, expression: str):
    workflow = tmp_path / "indexed-event.yml"
    workflow.write_text(
        f"""name: Review
on: pull_request
permissions:
  contents: read
jobs:
  review:
    steps:
      - name: Run agent
        uses: vendor/claude-agent-action@v1
        with:
          prompt: \"Review: {expression}\"
""",
        encoding="utf-8",
    )

    findings = scan(workflow)

    assert any(item["rule_id"] == "AGENT_UNTRUSTED_EVENT_INPUT" for item in findings)


@pytest.mark.parametrize("env_scope", ["workflow", "job"])
def test_detects_untrusted_event_input_in_inherited_environment(tmp_path: Path, env_scope: str):
    workflow = tmp_path / f"{env_scope}-env.yml"
    expression = "${{ github.event.pull_request.body }}"
    workflow_env = f"env:\n  REVIEW_CONTEXT: {expression}\n" if env_scope == "workflow" else ""
    job_env = f"    env:\n      REVIEW_CONTEXT: {expression}\n" if env_scope == "job" else ""
    workflow.write_text(
        f"""name: Review
on: pull_request
{workflow_env}jobs:
  review:
{job_env}    permissions:
      contents: read
    steps:
      - name: Run agent
        run: echo review
""",
        encoding="utf-8",
    )

    findings = scan(workflow)

    event_finding = next(item for item in findings if item["rule_id"] == "AGENT_UNTRUSTED_EVENT_INPUT")
    assert event_finding["evidence"] in expression


def test_warns_when_agent_job_has_no_explicit_permissions(tmp_path: Path):
    workflow = tmp_path / "implicit.yml"
    workflow.write_text("""jobs:
  review:
    steps:
      - name: Run agent
        run: echo agent review
""", encoding="utf-8")

    findings = scan(workflow)
    assert [item["rule_id"] for item in findings] == ["AGENT_IMPLICIT_TOKEN_PERMISSIONS"]


def test_does_not_execute_workflow_run_commands(tmp_path: Path):
    marker = tmp_path / "should-not-exist"
    workflow = tmp_path / "workflow.yml"
    workflow.write_text(f"""jobs:
  test:
    steps:
      - name: Run agent
        run: touch {marker}
""", encoding="utf-8")

    scan(workflow)
    assert not marker.exists()


def test_duplicate_yaml_keys_are_rejected(tmp_path: Path):
    workflow = tmp_path / "duplicate.yml"
    workflow.write_text("""jobs:
  review:
    steps: []
    steps: []
""", encoding="utf-8")

    with pytest.raises(ScanError, match="invalid YAML"):
        scan(workflow)


def test_repository_root_discovers_github_workflows(tmp_path: Path):
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "review.yml").write_text(RISKY_WORKFLOW, encoding="utf-8")
    (tmp_path / "unrelated.yml").write_text("not: scanned\n", encoding="utf-8")

    assert scan(tmp_path)


def test_cli_json_and_fail_on_exit_code(tmp_path: Path, capsys):
    workflow = tmp_path / "risky.yml"
    workflow.write_text(RISKY_WORKFLOW, encoding="utf-8")

    status = main([str(workflow), "--json", "--fail-on", "high"])
    output = json.loads(capsys.readouterr().out)

    assert status == 1
    assert output["schema_version"] == "1"
    assert output["findings"]


@pytest.mark.parametrize(
    ("workflow_content", "expected_exit"),
    [(RISKY_WORKFLOW, 1), ("jobs: {}\n", 0)],
)
def test_cli_fail_on_none_fails_for_any_finding(tmp_path: Path, workflow_content: str, expected_exit: int):
    workflow = tmp_path / "case.yml"
    workflow.write_text(workflow_content, encoding="utf-8")

    assert main([str(workflow), "--fail-on", "none"]) == expected_exit


@pytest.mark.parametrize(("threshold", "expected_exit"), [("medium", 1), ("high", 0)])
def test_cli_threshold_handles_medium_only_findings(tmp_path: Path, threshold: str, expected_exit: int):
    workflow = tmp_path / "medium-only.yml"
    workflow.write_text(
        """name: Medium-only agent review
on: pull_request
permissions:
  contents: write
jobs:
  review:
    steps:
      - name: Run agent
        run: echo review
""",
        encoding="utf-8",
    )

    assert main([str(workflow), "--fail-on", threshold]) == expected_exit


def test_cli_returns_two_for_invalid_path(tmp_path: Path, capsys):
    status = main([str(tmp_path / "missing.yml")])
    assert status == 2
    assert "does not exist" in capsys.readouterr().err


def test_cli_json_mode_keeps_invalid_path_diagnostics_off_stdout(tmp_path: Path, capsys):
    status = main([str(tmp_path / "missing.yml"), "--json"])

    captured = capsys.readouterr()
    assert status == 2
    assert captured.out == ""
    assert "does not exist" in captured.err


def test_empty_directory_is_not_reported_as_clean(tmp_path: Path):
    with pytest.raises(ScanError, match="no workflow YAML files found"):
        scan(tmp_path)
