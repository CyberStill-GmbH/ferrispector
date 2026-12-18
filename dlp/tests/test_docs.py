#!/usr/bin/env python3
"""Checks RabbitDLP docs stay internally consistent.

Run from the repository root or any other working directory:

    python -m unittest discover -s dlp/tests -p "test_*.py"
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

REQUIREMENT_ID = re.compile(
    r"^(?:FR-(?:DET|POL|CHN|ENC|EVT|FLT|PKG|INT)"
    r"|NFR-(?:SEC|PRIV|PERF|REL|OPS|SUP|CMP|PORT|MNT))-\d{3}$"
)
ADR_FILE = re.compile(r"^\d{4}-[a-z0-9-]+\.md$")
ADR_SECTIONS = (
    "Status",
    "Date",
    "Context",
    "Decision",
    "Consequences",
    "Alternatives considered",
)
ADR_STATUS = {"Proposed", "Accepted", "Superseded", "Deprecated"}
REQUIREMENT_STATUS = {"Implemented", "Partial", "Planned"}
MERMAID_KEYWORDS = {
    "flowchart",
    "graph",
    "sequenceDiagram",
    "classDiagram",
    "stateDiagram",
    "stateDiagram-v2",
    "erDiagram",
    "journey",
    "gantt",
    "pie",
    "gitGraph",
    "mindmap",
    "timeline",
    "quadrantChart",
    "requirementDiagram",
    "C4Context",
    "C4Container",
    "C4Component",
    "C4Dynamic",
    "C4Deployment",
    "sankey-beta",
    "xychart-beta",
    "block-beta",
    "packet-beta",
    "architecture-beta",
    "kanban",
    "radar-beta",
}
LINK = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
HTML_REF = re.compile(r"(?:href|src)\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
FENCE = re.compile(r"^\s*(```+|~~~+)")


def markdown_files():
    roots = [REPO / "docs" / "dlp", REPO / "dlp"]
    found = []
    for root in roots:
        found.extend(path for path in root.rglob("*.md") if path.is_file())
    readme = REPO / "README.md"
    if readme.is_file():
        found.append(readme)
    return sorted(set(found))


def display(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO).as_posix()
    except ValueError:
        return str(path)


def fence_lines(text: str):
    """Line numbers (1-based) that sit inside a fenced block, excluding the fences."""
    hidden = set()
    open_mark = None
    for number, line in enumerate(text.splitlines(), start=1):
        match = FENCE.match(line)
        if open_mark is None:
            if match:
                open_mark = match.group(1)[0]
            continue
        if match and match.group(1)[0] == open_mark:
            open_mark = None
            continue
        hidden.add(number)
    return hidden


def link_target(raw: str) -> str | None:
    """Return a relative path, or None when the target is not a file we check."""
    target = raw.strip()
    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1].strip()
    if not target or target.startswith(("#", "http://", "https://", "mailto:", "//")):
        return None
    target = target.split()[0]
    target = target.split("#", 1)[0].strip()
    if not target:
        return None
    return target


def iter_links(text: str):
    hidden = fence_lines(text)
    for number, line in enumerate(text.splitlines(), start=1):
        if number in hidden:
            continue
        for pattern in (LINK, HTML_REF):
            for match in pattern.finditer(line):
                yield number, match.group(1)


def table_rows(text: str):
    """Yield (line_number, cells) for rows in tables that have an ID column."""
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        if not lines[index].lstrip().startswith("|"):
            index += 1
            continue
        block = []
        while index < len(lines) and lines[index].lstrip().startswith("|"):
            block.append((index + 1, lines[index]))
            index += 1
        if len(block) < 2:
            continue
        header = split_row(block[0][1])
        if "ID" not in header or "Status" not in header or "Verification" not in header:
            continue
        id_at = header.index("ID")
        status_at = header.index("Status")
        verify_at = header.index("Verification")
        for line_number, raw in block[2:]:
            cells = split_row(raw)
            if not cells or all(set(cell) <= set("-: ") for cell in cells):
                continue
            if max(id_at, status_at, verify_at) >= len(cells):
                yield line_number, None, cells
                continue
            yield line_number, (cells[id_at], cells[status_at], cells[verify_at]), cells


def split_row(raw: str):
    parts = [part.strip() for part in raw.strip().strip("|").split("|")]
    return parts


def verification_tokens(cell: str):
    text = cell.replace("`", "").strip()
    return [part.strip() for part in text.split(",") if part.strip()]


def is_existing_test(token: str) -> bool:
    """A citation counts as a test when it is a test file or a Rust file with #[test]."""
    candidate = REPO / token
    if not candidate.is_file():
        return False
    if token.startswith("dlp/tests/") or candidate.name.lower().startswith("test"):
        return True
    if candidate.suffix == ".rs" and "#[test]" in candidate.read_text(encoding="utf-8", errors="replace"):
        return True
    return False


class DocumentationTests(unittest.TestCase):
    def test_repo_root_is_the_ferrispector_tree(self):
        self.assertTrue((REPO / "docs" / "dlp" / "STATUS.md").is_file(), REPO)
        self.assertTrue((REPO / "dlp" / "tests").is_dir(), REPO)

    def test_relative_markdown_links_resolve(self):
        errors = []
        for path in markdown_files():
            text = path.read_text(encoding="utf-8")
            for line_number, raw in iter_links(text):
                target = link_target(raw)
                if target is None:
                    continue
                resolved = (path.parent / target).resolve()
                if not resolved.exists():
                    errors.append(
                        f"{display(path)}:{line_number}: link target {raw!r} "
                        f"does not exist at {resolved}"
                    )
        if errors:
            self.fail(str(len(errors)) + " relative link(s) are broken:\n" + "\n".join(errors))

    def test_adr_files_and_index(self):
        directory = REPO / "docs" / "dlp" / "adr"
        self.assertTrue(directory.is_dir(), directory)
        files = sorted(
            path for path in directory.iterdir()
            if path.is_file() and path.name != "README.md"
        )
        errors = []
        numbers = {}
        for path in files:
            if not ADR_FILE.match(path.name):
                errors.append(
                    f"{display(path)}: file name must match ^\\d{{4}}-[a-z0-9-]+\\.md$"
                )
                continue
            number = path.name[:4]
            if number in numbers:
                errors.append(
                    f"{display(path)}: number {number} is also used by {display(numbers[number])}"
                )
            numbers[number] = path
            text = path.read_text(encoding="utf-8")
            heading = next((line for line in text.splitlines() if line.startswith("# ")), "")
            match = re.match(r"^# (\d{4})\. \S", heading)
            if not match:
                errors.append(
                    f"{display(path)}: first heading must look like '# {number}. Title', found {heading!r}"
                )
            elif match.group(1) != number:
                errors.append(
                    f"{display(path)}: title number {match.group(1)} does not match file number {number}"
                )
            for section in ADR_SECTIONS:
                if not re.search(rf"(?m)^## {re.escape(section)}\s*$", text):
                    errors.append(f"{display(path)}: missing section '## {section}'")
            status = _section_body(text, "Status")
            first = next((line.strip() for line in status.splitlines() if line.strip()), "")
            if first not in ADR_STATUS:
                errors.append(
                    f"{display(path)}: status must be one of {sorted(ADR_STATUS)}, found {first!r}"
                )
        index = directory / "README.md"
        if not index.is_file():
            errors.append("docs/dlp/adr/README.md is missing")
        else:
            linked = []
            index_text = index.read_text(encoding="utf-8")
            for _line, raw in iter_links(index_text):
                target = link_target(raw)
                if target is None:
                    continue
                name = Path(target).name
                if ADR_FILE.match(name):
                    linked.append(name)
            linked_set = set(linked)
            file_set = {path.name for path in files if ADR_FILE.match(path.name)}
            if len(linked) != len(linked_set):
                duplicates = sorted({name for name in linked if linked.count(name) > 1})
                errors.append(
                    "docs/dlp/adr/README.md links these ADR files more than once: "
                    + ", ".join(duplicates)
                )
            missing = sorted(file_set - linked_set)
            extra = sorted(linked_set - file_set)
            if missing or extra:
                errors.append(
                    "docs/dlp/adr/README.md must link exactly the ADR files in that directory. "
                    f"Not linked: {missing or 'none'}. Linked but absent: {extra or 'none'}."
                )
        if errors:
            self.fail(str(len(errors)) + " ADR problem(s):\n" + "\n".join(errors))

    def test_requirement_ids_and_verification(self):
        errors = []
        seen = {}
        for name in ("FUNCTIONAL.md", "NON-FUNCTIONAL.md"):
            path = REPO / "docs" / "dlp" / "requirements" / name
            self.assertTrue(path.is_file(), path)
            text = path.read_text(encoding="utf-8")
            rows = list(table_rows(text))
            self.assertTrue(rows, f"{display(path)} has no requirement table with ID, Status, and Verification")
            for line_number, parsed, _cells in rows:
                if parsed is None:
                    errors.append(
                        f"{display(path)}:{line_number}: table row has fewer cells than the header"
                    )
                    continue
                identifier, status, verification = parsed
                if not REQUIREMENT_ID.match(identifier):
                    errors.append(
                        f"{display(path)}:{line_number}: requirement id {identifier!r} "
                        "must look like FR-DET-001 or NFR-SEC-001"
                    )
                elif identifier in seen:
                    previous = seen[identifier]
                    errors.append(
                        f"{display(path)}:{line_number}: duplicate requirement id {identifier} "
                        f"(also at {previous})"
                    )
                else:
                    seen[identifier] = f"{display(path)}:{line_number}"
                if status not in REQUIREMENT_STATUS:
                    errors.append(
                        f"{display(path)}:{line_number}: status {status!r} for {identifier} "
                        f"must be one of {sorted(REQUIREMENT_STATUS)}"
                    )
                    continue
                tokens = verification_tokens(verification)
                paths = []
                has_field_test = False
                has_dash = False
                bad_tokens = []
                for token in tokens:
                    if token == "-":
                        has_dash = True
                    elif token == "field test":
                        has_field_test = True
                    else:
                        candidate = REPO / token
                        if candidate.exists():
                            paths.append(token)
                        else:
                            bad_tokens.append(token)
                if bad_tokens:
                    errors.append(
                        f"{display(path)}:{line_number}: {identifier} cites a verification path "
                        "that is not in the repo: " + ", ".join(bad_tokens)
                    )
                if status in {"Implemented", "Partial"} and not paths and not has_field_test:
                    errors.append(
                        f"{display(path)}:{line_number}: {identifier} is {status} but Verification "
                        "has no existing repo path and is not 'field test' "
                        f"(cell was {verification!r})"
                    )
                if status == "Implemented" and not any(is_existing_test(token) for token in paths):
                    errors.append(
                        f"{display(path)}:{line_number}: {identifier} is Implemented but cites no "
                        "existing test (a file under dlp/tests, a file named test*, or a Rust "
                        f"file that contains #[test]). Cell was {verification!r}"
                    )
                if status == "Planned" and not tokens:
                    errors.append(
                        f"{display(path)}:{line_number}: {identifier} is Planned; "
                        "set Verification to '-' or to a path that exists"
                    )
                if status == "Planned" and not has_dash and not paths and not has_field_test and not bad_tokens:
                    errors.append(
                        f"{display(path)}:{line_number}: {identifier} is Planned; "
                        "Verification must be '-' or an existing path"
                    )
        if errors:
            self.fail(str(len(errors)) + " requirement problem(s):\n" + "\n".join(errors))

    def test_threat_ids_are_unique(self):
        path = REPO / "docs" / "dlp" / "security" / "THREAT-MODEL.md"
        text = path.read_text(encoding="utf-8")
        identifiers = re.findall(r"(?m)^\| (T-\d+) \|", text)
        self.assertGreater(len(identifiers), 0, "threat index table is missing")
        duplicates = sorted({item for item in identifiers if identifiers.count(item) > 1})
        self.assertEqual(duplicates, [], f"duplicate threat ids: {duplicates}")

    def test_rabbitdlp_workflow_defines_the_pilot_jobs(self):
        """NFR-OPS-001: the workflow is what runs the pilot checks. This does not claim a green run."""
        text = (REPO / ".github" / "workflows" / "rabbitdlp.yaml").read_text(encoding="utf-8")
        for job in (
            "agent-and-packaging:",
            "wazuh-logtest:",
            "corpus-with-fork-engine:",
            "protect-windows:",
            "protect-linux:",
        ):
            self.assertIn(job, text)
        self.assertIn('python -m unittest discover -s dlp/tests -p "test_*.py"', text)
        self.assertIn("wazuh-logtest", text)
        self.assertIn("dlp-promotion-gate.py", text)

    def test_rabbitdlp_actions_are_pinned_to_commits(self):
        """NFR-SUP-001: every uses: is a 40-character commit, not a floating tag."""
        uses = re.compile(r"uses:\s+\S+@([0-9a-fA-F]{40})\b")
        floating = re.compile(r"uses:\s+\S+@(v\d|main|master|latest)\b")
        for name in ("rabbitdlp.yaml", "rabbitdlp-release.yaml"):
            text = (REPO / ".github" / "workflows" / name).read_text(encoding="utf-8")
            pins = uses.findall(text)
            self.assertGreater(len(pins), 0, name)
            self.assertIsNone(floating.search(text), name)

    def test_release_workflow_attests_every_published_asset(self):
        """Phase 0: gh attestation verify must succeed for every draft-release asset."""
        text = (REPO / ".github" / "workflows" / "rabbitdlp-release.yaml").read_text(encoding="utf-8")
        attest = text.split("subject-path: |", 1)[1].split("uses:", 1)[0]
        publish = text.split("files: |", 1)[1]
        attested = {line.strip() for line in attest.splitlines() if line.strip().startswith("dist/")}
        published = {line.strip() for line in publish.splitlines() if line.strip().startswith("dist/")}
        self.assertTrue(published, "release workflow publishes no dist/ assets")
        self.assertEqual(published - attested, set(), "published assets missing from attestation subject-path")
        self.assertIn("draft: true", text)
        self.assertIn("RABBITDLP_REQUIRE_INSTALLERS: '1'", text)

    def test_mermaid_blocks_start_with_a_known_diagram(self):
        errors = []
        blocks = 0
        for path in markdown_files():
            text = path.read_text(encoding="utf-8")
            for match in re.finditer(r"```mermaid[^\n]*\n(.*?)```", text, re.DOTALL):
                blocks += 1
                body = match.group(1)
                start = text[: match.start()].count("\n") + 1
                content = [line for line in body.splitlines() if line.strip()]
                if not content:
                    errors.append(
                        f"{display(path)}:{start}: mermaid block is empty; "
                        "start it with a diagram type such as flowchart or C4Context"
                    )
                    continue
                keyword = content[0].strip().split()[0]
                if keyword not in MERMAID_KEYWORDS:
                    errors.append(
                        f"{display(path)}:{start}: mermaid block starts with {keyword!r}, "
                        "which is not a known diagram type "
                        "(expected flowchart, C4Context, C4Container, C4Component, "
                        "C4Deployment, sequenceDiagram, ...)"
                    )
        self.assertGreater(blocks, 0, "no mermaid blocks found under docs/dlp or dlp")
        if errors:
            self.fail(str(len(errors)) + " mermaid problem(s):\n" + "\n".join(errors))


def _section_body(text: str, heading: str) -> str:
    match = re.search(
        rf"(?ms)^## {re.escape(heading)}\s*$\n(.*?)(?=^## |\Z)",
        text,
    )
    return match.group(1) if match else ""


if __name__ == "__main__":
    unittest.main()
