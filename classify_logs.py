#!/usr/bin/env python3
"""
Classify log files by source using OpenAI (when available) with a heuristic fallback.

The script scans a directory for `.log` files, samples each file, and asks an LLM
to identify the probable log sources. If the OpenAI client is unavailable or a
request fails, a lightweight keyword-based heuristic is used instead.
"""

from __future__ import annotations

import argparse
import json
import os
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


DEFAULT_MODEL = "gpt-4o-mini"
DEFAULT_MAX_CHARS = 6000


class OpenAIUnavailableError(RuntimeError):
    """Raised when OpenAI cannot be used but was explicitly requested."""


def try_import_openai():
    try:
        from openai import OpenAI  # type: ignore
    except ImportError:
        return None
    return OpenAI


def extract_json_block(text: str) -> Dict:
    """Return the first JSON object embedded in `text`."""
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError("No JSON object found in response.")
    raw = text[start : end + 1]
    return json.loads(raw)


@dataclass
class ClassificationResult:
    source: str
    score: float
    evidence: Optional[str] = None


class OpenAIClassifier:
    """Wrapper around the OpenAI client with graceful downgrade behaviour."""

    def __init__(self, model: str = DEFAULT_MODEL) -> None:
        OpenAI = try_import_openai()  # noqa: N806
        if OpenAI is None:
            raise OpenAIUnavailableError("openai package is not installed.")
        try:
            self.client = OpenAI()
        except Exception as exc:  # pragma: no cover - depends on environment
            raise OpenAIUnavailableError(str(exc)) from exc
        self.model = model

    def classify(self, snippet: str) -> Sequence[ClassificationResult]:
        system_prompt = (
            "You are an expert observability engineer who recognises log formats. "
            "Given a snippet of log file content, identify all plausible log sources "
            "(for example: 'AWS CloudWatch (EC2)', 'NGINX access log', 'Prometheus scrape'). "
            "Respond with JSON."
        )
        snippet = snippet.strip()
        if not snippet:
            return []
        user_prompt = textwrap.dedent(
            f"""
            Determine the log source types present in the following snippet:

            ```log
            {snippet}
            ```

            Return a JSON object with the shape:
            {{
              "sources": [
                {{
                  "name": "<readable source name>",
                  "confidence": <number between 0 and 1>,
                  "evidence": "<short phrase citing tokens that led you to the classification>"
                }}
              ],
              "notes": "<optional clarifications>"
            }}
            """
        ).strip()
        try:
            response_text = self._call_responses_api(system_prompt, user_prompt)
        except AttributeError:
            response_text = self._call_chat_completions_api(system_prompt, user_prompt)
        response_json = extract_json_block(response_text)
        raw_sources = response_json.get("sources", [])
        results: List[ClassificationResult] = []
        for item in raw_sources:
            name = str(item.get("name", "")).strip()
            if not name:
                continue
            confidence = item.get("confidence", 0)
            try:
                score = float(confidence)
            except (TypeError, ValueError):
                score = 0.0
            evidence = item.get("evidence")
            results.append(ClassificationResult(source=name, score=max(0.0, min(1.0, score)), evidence=evidence))
        return results

    def _call_responses_api(self, system_prompt: str, user_prompt: str) -> str:
        response = self.client.responses.create(  # type: ignore[attr-defined]
            model=self.model,
            input=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            max_output_tokens=400,
        )
        # The new Responses API returns a list of content parts; coalesce text parts.
        parts: List[str] = []
        for item in getattr(response, "output", []):  # pragma: no cover - SDK dependent
            if getattr(item, "type", None) == "output_text":
                parts.append(getattr(item, "text", ""))
        if not parts:
            # Fallback to the `content` attribute if present.
            parts = [getattr(response, "content", "")]
        return "\n".join(parts).strip()

    def _call_chat_completions_api(self, system_prompt: str, user_prompt: str) -> str:
        response = self.client.chat.completions.create(  # type: ignore[attr-defined]
            model=self.model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            max_tokens=400,
            temperature=0.2,
        )
        choice = response.choices[0]
        return choice.message.content.strip()  # type: ignore[return-value]


class HeuristicClassifier:
    """Simple keyword-based fallback for environments without AI connectivity."""

    RULES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
        ("AWS CloudWatch (EC2)", ("cloudwatch", "autoscaling", "cpuutilization", "i-0")),
        ("Google Cloud Logging (GKE)", ("jsonpayload", "k8s_container", "gke", "namespace")),
        ("Node.js Express (Winston JSON)", ("\"level\"", "\"timestamp\"", "\"requestid\"", "winston")),
        ("Python Flask", ("in app:", "flask", "traceback", "user login")),
        ("Kubernetes kubelet", ("kubelet", "syncloop", "pod_workers.go", "kubelet.go")),
        ("Docker daemon", ("docker", "container", "containerd", "level=error")),
        ("OpenTelemetry Collector", ("exporterhelper", "otlpexporter", "span batch", "queued_retry")),
        ("Prometheus scrape", ("scrape manager", "scrape failed", "prometheus", "caller=scrape")),
        ("PostgreSQL", ("duplicate key value", "statement:", "connection authorized", "postgresql")),
        ("MongoDB", ("planSummary", "\"collscan\"", "\"slow query\"", "\"attr\":{\"type\":\"command\"")),
        ("NGINX access log", ("\"get /", "\"post /", "upstream_response_time", "request_time=")),
        ("Palo Alto Firewall", ("palo alto", "threat", "pan-", "spyware")),
        ("GitHub Actions", ("workflow run started", "github actions", "workflow failed", "step")),
        ("Jenkins", ("jenkins", "workspace /var/lib/jenkins", "build step", "finished: failure")),
    )

    def classify(self, text: str) -> Sequence[ClassificationResult]:
        text_lower = text.lower()
        matches: List[ClassificationResult] = []
        for label, keywords in self.RULES:
            hits = sum(1 for keyword in keywords if keyword in text_lower)
            if hits:
                score = round(hits / len(keywords), 2)
                evidence = ", ".join(k for k in keywords if k in text_lower)
                matches.append(ClassificationResult(source=label, score=score, evidence=evidence))
        matches.sort(key=lambda item: item.score, reverse=True)
        return matches


def iter_log_files(root: Path) -> Iterable[Path]:
    for path in root.rglob("*.log"):
        if path.is_file():
            yield path


def sample_text(path: Path, limit: int) -> str:
    data = path.read_text(errors="ignore")
    if len(data) <= limit:
        return data
    return data[:limit]


def run_classification(
    path: Path,
    use_ai: bool,
    openai_model: str,
    max_chars: int,
) -> Tuple[str, Sequence[ClassificationResult], Optional[str]]:
    snippet = sample_text(path, max_chars)
    ai_error: Optional[str] = None
    results: Sequence[ClassificationResult] = []
    if use_ai:
        try:
            classifier = OpenAIClassifier(model=openai_model)
            results = classifier.classify(snippet)
        except OpenAIUnavailableError as exc:
            ai_error = str(exc)
        except Exception as exc:  # pragma: no cover - network dependent
            ai_error = f"OpenAI request failed: {exc}"
    if not results:
        heuristic = HeuristicClassifier()
        results = heuristic.classify(snippet)
    return snippet, results, ai_error


def format_results(path: Path, results: Sequence[ClassificationResult], ai_error: Optional[str]) -> str:
    lines = [f"# {path}"]
    if ai_error:
        lines.append(f"  ⚠️  OpenAI unavailable: {ai_error}")
    if not results:
        lines.append("  No confident classification. Review the log manually.")
        return "\n".join(lines)
    for item in results:
        evidence = f" (evidence: {item.evidence})" if item.evidence else ""
        lines.append(f"  - {item.source} — score {item.score:.2f}{evidence}")
    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Identify log sources in .log files using AI.")
    parser.add_argument(
        "--logs-dir",
        default="sample_logs",
        help="Directory to scan for .log files (default: %(default)s)",
    )
    parser.add_argument(
        "--max-chars",
        type=int,
        default=DEFAULT_MAX_CHARS,
        help="Maximum number of characters sampled from each log file.",
    )
    parser.add_argument(
        "--openai-model",
        default=os.environ.get("LOG_CLASSIFIER_OPENAI_MODEL", DEFAULT_MODEL),
        help="OpenAI model to use when AI classification is enabled.",
    )
    parser.add_argument(
        "--ai",
        choices=("auto", "never"),
        default="auto",
        help="Use 'never' to skip OpenAI entirely. 'auto' tries AI then falls back.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    logs_root = Path(args.logs_dir).expanduser()
    if not logs_root.exists():
        raise FileNotFoundError(f"Logs directory not found: {logs_root}")

    log_files = sorted(iter_log_files(logs_root))
    if not log_files:
        print(f"No .log files found under {logs_root}")
        return

    use_ai = args.ai == "auto"
    print(f"Scanning {len(log_files)} log file(s) under {logs_root}...\n")
    for log_path in log_files:
        snippet, results, ai_error = run_classification(
            log_path, use_ai=use_ai, openai_model=args.openai_model, max_chars=args.max_chars
        )
        print(format_results(log_path, results, ai_error))
        print()

    if use_ai:
        print("Tip: set OPENAI_API_KEY and install `openai` to enable AI-powered classification.")


if __name__ == "__main__":
    main()
