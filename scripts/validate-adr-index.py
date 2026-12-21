#!/usr/bin/env python3
"""
validate-adr-index.py

Validates ADR index integrity, lifecycle states, supersession links, affected-service metadata,
duplicate ADR numbers, broken links in docs/adr and docs/specs, normative source ownership,
and CI detection of contradictory summaries in summary documents.

Usage:
    python3 scripts/validate-adr-index.py [--update-index] [--root REPO_ROOT]
"""

import argparse
import pathlib
import re
import sys
import urllib.parse

ALLOWED_STATUSES = {"draft", "proposed", "accepted", "rejected", "superseded"}


def slugify(text: str) -> str:
    text = text.lower()
    text = re.sub(r"[^\w\s-]", "", text)
    text = re.sub(r"[\s_]+", "-", text)
    return text.strip("-")


def parse_adr_file(path: pathlib.Path):
    text = path.read_text(encoding="utf-8")
    filename = path.name

    # Check filename format: ADR-XXXX-description.md
    fn_match = re.fullmatch(r"ADR-(\d{4})-(.+)\.md", filename)
    if not fn_match:
        raise ValueError(f"Invalid ADR filename format: {filename} (expected ADR-XXXX-description.md)")

    number = fn_match.group(1)
    adr_id = f"ADR-{number}"

    # Heading check
    heading_m = re.search(r"^#\s+(ADR-\d{4})\b(?:[:\s—-]+(.*))?$", text, re.MULTILINE)
    if not heading_m:
        raise ValueError(f"{filename}: Top heading must start with '# ADR-XXXX'")
    heading_id = heading_m.group(1)
    if heading_id != adr_id:
        raise ValueError(f"{filename}: Heading ID {heading_id} does not match filename ID {adr_id}")
    heading_title = heading_m.group(2).strip() if heading_m.group(2) else ""

    # Status check
    status_m = re.search(r"^Status:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
    if not status_m:
        sec = re.search(r"^##\s+Status\s*\n+([^\n#]+)", text, re.MULTILINE | re.IGNORECASE)
        if sec:
            raw_status = sec.group(1).strip()
        else:
            raise ValueError(f"{filename}: Missing Status metadata header")
    else:
        raw_status = status_m.group(1).strip()

    first_word = raw_status.split()[0].rstrip(".").lower()
    if first_word not in ALLOWED_STATUSES:
        raise ValueError(f"{filename}: Invalid status '{raw_status}' (must begin with one of {ALLOWED_STATUSES})")

    # Date check
    date_m = re.search(r"^Date:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
    date = date_m.group(1).strip() if date_m else ""

    # Supersedes check
    supersedes = []
    sup_m = re.search(r"^Supersedes:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
    if sup_m and sup_m.group(1).strip().lower() != "none":
        supersedes = re.findall(r"ADR-\d{4}", sup_m.group(1))

    # Superseded-by check
    superseded_by = []
    supby_m = re.search(r"^Superseded-by:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
    if supby_m and supby_m.group(1).strip().lower() != "none":
        superseded_by = re.findall(r"ADR-\d{4}", supby_m.group(1))

    # Affected services check
    aff_m = re.search(r"^(Affected services?|Affected-services?|Services?|Components?|Scope):\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
    if not aff_m or not aff_m.group(2).strip():
        raise ValueError(f"{filename}: Missing or empty Affected-services metadata")
    affected_services = [s.strip() for s in aff_m.group(2).split(",") if s.strip()]

    return {
        "id": adr_id,
        "number": number,
        "filename": filename,
        "path": path,
        "title": heading_title,
        "status_raw": raw_status,
        "status": first_word.capitalize(),
        "date": date,
        "supersedes": supersedes,
        "superseded_by": superseded_by,
        "affected_services": affected_services,
        "text": text,
    }


def validate_adr_dir(adr_dir: pathlib.Path):
    adr_files = sorted(list(adr_dir.glob("ADR-*.md")))
    if not adr_files:
        raise ValueError(f"No ADR files found in {adr_dir}")

    records = {}

    for path in adr_files:
        rec = parse_adr_file(path)
        adr_id = rec["id"]
        if adr_id in records:
            raise ValueError(f"Duplicate ADR number detected: {adr_id} ({path.name} and {records[adr_id]['filename']})")
        records[adr_id] = rec

    # Validate supersession links and cycles
    for adr_id, rec in records.items():
        for target in rec["supersedes"]:
            if target not in records:
                raise ValueError(f"{rec['filename']}: Supersedes link points to non-existent ADR '{target}'")
        for target in rec["superseded_by"]:
            if target not in records:
                raise ValueError(f"{rec['filename']}: Superseded-by link points to non-existent ADR '{target}'")

        if rec["status"] == "Superseded" and not rec["superseded_by"]:
            raise ValueError(f"{rec['filename']}: Status is Superseded but Superseded-by metadata is empty")

    # Cycle detection follows the canonical forward relation only.  The
    # metadata is intentionally bidirectional: a successor may declare
    # ``Supersedes: ADR-xxxx`` while the predecessor records the reciprocal
    # ``Superseded-by: ADR-yyyy``.  Traversing both fields treats every valid
    # reciprocal pair as a false cycle.
    visited = set()

    def visit(adr_id, stack):
        if adr_id in stack:
            cycle = " -> ".join(stack[stack.index(adr_id) :] + [adr_id])
            raise ValueError(f"ADR supersession cycle detected: {cycle}")
        if adr_id in visited:
            return
        stack.append(adr_id)
        for target in records[adr_id]["supersedes"]:
            visit(target, stack)
        stack.pop()
        visited.add(adr_id)

    for adr_id in records:
        visit(adr_id, [])

    return records


def generate_adr_index_table(records: dict) -> str:
    lines = [
        "## ADR index",
        "",
        "| ADR | Subject | Status | Affected Services |",
        "| --- | --- | --- | --- |",
    ]
    for adr_id, rec in sorted(records.items()):
        title = rec["title"].replace("|", "\\|")
        status = rec["status"]
        services = ", ".join(rec["affected_services"])
        link = f"[{rec['id']}]({rec['filename']})"
        lines.append(f"| {link} | {title} | {status} | {services} |")
    return "\n".join(lines)


STATUS_WORD_RE = re.compile(
    r"\b(accepted|proposed|draft|rejected|superseded)\b", re.IGNORECASE
)
RELATION_RE = re.compile(r"\b(superseded(?:\s+|-)by|supersedes)\b", re.IGNORECASE)
NEGATED_LIFECYCLE_PREFIX_RE = re.compile(
    r"(?:\bnot\b|\bnon\b)(?:[\s-]+[\w-]+){0,2}[\s-]*$", re.IGNORECASE
)
INDEX_HEADING_RE = re.compile(r"^##[ \t]+ADR index[ \t]*\r?$", re.MULTILINE)
NEXT_H2_RE = re.compile(r"^##[ \t]+\S", re.MULTILINE)


def _has_negated_lifecycle_prefix(text: str, start: int) -> bool:
    """Return whether a lifecycle/relation word is explicitly negated.

    Negated status prose is not a canonical lifecycle annotation. Reject it
    rather than treating ``not accepted`` as either an ``Accepted`` claim or a
    harmless non-claim; both interpretations are fail-open.
    """
    return bool(
        NEGATED_LIFECYCLE_PREFIX_RE.search(text[max(0, start - 32) : start])
    )


def _adr_index_section(text: str, readme_path: pathlib.Path):
    """Return the required ``## ADR index`` heading, body, and section end.

    A renamed or missing heading must fail closed: silently skipping the
    section would disable every index annotation check while the filename
    presence check could still be satisfied elsewhere in the document.
    """
    headings = list(INDEX_HEADING_RE.finditer(text))
    if not headings:
        raise ValueError(
            f"{readme_path}: missing required '## ADR index' section heading"
        )
    if len(headings) > 1:
        raise ValueError(
            f"{readme_path}: multiple '## ADR index' section headings"
        )
    heading = headings[0]
    next_heading = NEXT_H2_RE.search(text, heading.end())
    section_end = next_heading.start() if next_heading else len(text)
    return heading, text[heading.end() : section_end], section_end


def _validate_status_and_relation_claims(
    claim_text: str,
    rec: dict,
    readme_path: pathlib.Path,
    adr_id: str,
    label: str,
):
    """Validate lifecycle and supersession claims across a full index field.

    Status words are recognized anywhere outside relation expressions, so
    prefixes such as ``Status:`` or ``Currently`` cannot hide a contradictory
    lifecycle claim. Relation keywords are scanned across the entire field so
    all named targets are checked (not only the first target or first clause),
    including qualifier words, comma/``and`` target lists, and hyphenated
    ``superseded-by`` metadata style.

    Only the two explicit ADR-0170 metadata-description forms are exempt from
    relation-target requirements. Arbitrary prose beginning with ``metadata``
    (for example ``superseded by metadata ADR-0002``) remains a real claim and
    fails against the authoritative ADR metadata.
    """
    relation_matches = list(RELATION_RE.finditer(claim_text))
    relation_spans = []
    for idx, relation_match in enumerate(relation_matches):
        next_relation_start = (
            relation_matches[idx + 1].start()
            if idx + 1 < len(relation_matches)
            else len(claim_text)
        )
        semicolon = claim_text.find(";", relation_match.end())
        clause_end = next_relation_start
        if semicolon != -1:
            clause_end = min(clause_end, semicolon)
        relation_spans.append(
            {
                "match": relation_match,
                "clause_end": clause_end,
                "target_span_end": next_relation_start,
            }
        )

    # Mask relation keywords and status qualifiers on relation targets before
    # scanning lifecycle words. A qualifier before a target (``superseded by
    # accepted ADR-0186``) describes that target, not the record being
    # validated. Status text after the final target in the clause remains a
    # lifecycle claim, so ``superseded by ADR-0002, proposed`` cannot hide a
    # contradictory status behind the relation expression.
    masked = list(claim_text)
    for span in relation_spans:
        relation_match = span["match"]
        for pos in range(relation_match.start(), relation_match.end()):
            masked[pos] = " "
        clause = claim_text[relation_match.end() : span["clause_end"]]
        clause_targets = list(re.finditer(r"ADR-\d{4}", clause, re.IGNORECASE))
        if not clause_targets:
            continue
        last_target_end = relation_match.end() + clause_targets[-1].end()
        for status_match in STATUS_WORD_RE.finditer(
            claim_text, relation_match.end(), last_target_end
        ):
            for pos in range(status_match.start(), status_match.end()):
                masked[pos] = " "
    status_text = "".join(masked)
    expected_statuses = set()
    for status_match in STATUS_WORD_RE.finditer(status_text):
        if _has_negated_lifecycle_prefix(status_text, status_match.start()):
            raise ValueError(
                f"{readme_path}: index {label} for {adr_id} uses negated "
                f"lifecycle wording: {status_match.group(0)!r}"
            )
        expected_statuses.add(status_match.group(1).capitalize())

    for span in relation_spans:
        relation_match = span["match"]
        if _has_negated_lifecycle_prefix(claim_text, relation_match.start()):
            raise ValueError(
                f"{readme_path}: index {label} for {adr_id} uses a negated "
                "supersession relation"
            )
        keyword = relation_match.group(1).lower()
        is_superseded_by = keyword.startswith("superseded")
        clause_remainder = claim_text[relation_match.end() : span["clause_end"]]
        clause_remainder_stripped = clause_remainder.strip().lower()

        # ADR-0170's index note describes another record's Supersedes metadata
        # and its own empty Superseded-by metadata. Match those complete
        # clauses only; never accept arbitrary prose after a metadata keyword.
        if not is_superseded_by and re.fullmatch(
            r"metadata\s+names\s+this\s+record[.\s]*", clause_remainder_stripped
        ):
            trailing = claim_text[span["clause_end"] : span["target_span_end"]]
            if re.search(r"ADR-\d{4}", trailing, re.IGNORECASE):
                raise ValueError(
                    f"{readme_path}: index {label} for {adr_id} appends an "
                    "ADR target to the exempt metadata description"
                )
            continue
        if is_superseded_by and re.fullmatch(
            r"metadata\s+remains\s+none[.\s]*", clause_remainder_stripped
        ):
            if rec["superseded_by"]:
                raise ValueError(
                    f"{readme_path}: index {label} for {adr_id} declares Superseded-by metadata remains none but metadata declares {rec['superseded_by']}"
                )
            trailing = claim_text[span["clause_end"] : span["target_span_end"]]
            if re.search(r"ADR-\d{4}", trailing, re.IGNORECASE):
                raise ValueError(
                    f"{readme_path}: index {label} for {adr_id} appends an "
                    "ADR target to the exempt metadata description"
                )
            continue

        remainder = claim_text[relation_match.end() : span["target_span_end"]]
        remainder_stripped = remainder.lstrip().lower()
        targets = [
            target.upper()
            for target in re.findall(r"ADR-\d{4}", remainder, re.IGNORECASE)
        ]
        declared_targets = rec["superseded_by"] if is_superseded_by else rec["supersedes"]
        if is_superseded_by:
            expected_statuses.add("Superseded")

        if not targets:
            if re.match(r"^none\b", remainder_stripped):
                if declared_targets:
                    raise ValueError(
                        f"{readme_path}: index {label} for {adr_id} declares {keyword} none but metadata declares {declared_targets}"
                    )
                continue
            raise ValueError(
                f"{readme_path}: index {label} for {adr_id} declares {keyword} without an ADR target"
            )

        missing_targets = [target for target in targets if target not in declared_targets]
        if missing_targets:
            if is_superseded_by:
                raise ValueError(
                    f"{readme_path}: index {label} for {adr_id} declares supersession by {targets} but Superseded-by metadata is {rec['superseded_by'] or 'empty'}"
                )
            raise ValueError(
                f"{readme_path}: index {label} for {adr_id} declares Supersedes {targets} but metadata declares {rec['supersedes'] or 'none'}"
            )

    for expected_status in sorted(expected_statuses):
        if rec["status"] != expected_status:
            raise ValueError(
                f"{readme_path}: index {label} for {adr_id} declares {expected_status!r} but metadata declares {rec['status']!r}"
            )


def validate_index_metadata_annotations(text: str, records: dict, readme_path: pathlib.Path):
    """Validate the required ADR index entries and their annotations.

    Every ADR must have a canonical index entry inside the ``## ADR index``
    section. A filename mention in another section (or in index prose) is not
    an index entry and must not satisfy coverage. Bullet and table entries are
    both checked so neither form can bypass lifecycle/supersession validation.
    """
    _, index_body, _ = _adr_index_section(text, readme_path)
    indexed_entries = {}
    for line in index_body.splitlines():
        if line.lstrip().startswith("|"):
            cells = [
                cell.strip()
                for cell in re.split(r"(?<!\\)\|", line.strip().strip("|"))
            ]
            if not cells:
                continue
            first_cell = cells[0]
            if not re.search(r"ADR-\d{4}", first_cell, re.IGNORECASE):
                continue
            table_m = re.fullmatch(
                r"\[(ADR-\d{4})\]\(([^)]+)\)", first_cell, re.IGNORECASE
            )
            if not table_m:
                raise ValueError(
                    f"{readme_path}: index table row must use the canonical "
                    f"[ADR-XXXX](filename) link in its first cell: {first_cell!r}"
                )
            adr_id = table_m.group(1).upper()
            filename = table_m.group(2).strip()
            rec = records.get(adr_id)
            if rec is None:
                continue
            if len(cells) != 4:
                raise ValueError(
                    f"{readme_path}: index table row for {adr_id} has {len(cells)} columns, expected 4"
                )
            if filename != rec["filename"]:
                raise ValueError(
                    f"{readme_path}: index link for {adr_id} targets {filename}, expected {rec['filename']}"
                )
            indexed_entries.setdefault(adr_id, []).append(filename)
            status_text = cells[2]
            if not status_text:
                raise ValueError(
                    f"{readme_path}: index table row for {adr_id} has an empty Status cell"
                )
            _validate_status_and_relation_claims(
                status_text, rec, readme_path, adr_id, "status cell"
            )
            continue

        bullet_m = re.match(
            r"^\s*-\s*\[(ADR-\d{4})\]\(([^)]+)\)(.*)$",
            line,
            re.IGNORECASE,
        )
        if not bullet_m:
            if re.match(r"^\s*-\s+", line) and re.search(
                r"ADR-\d{4}", line, re.IGNORECASE
            ):
                raise ValueError(
                    f"{readme_path}: malformed ADR index bullet entry: {line.strip()!r}"
                )
            continue
        adr_id = bullet_m.group(1).upper()
        filename = bullet_m.group(2).strip()
        annotation = bullet_m.group(3).strip()
        annotation = re.sub(r"^(?:[—–-]\s*|:\s*)", "", annotation).strip()
        if annotation.startswith("(") and annotation.endswith(")"):
            annotation = annotation[1:-1].strip()
        rec = records.get(adr_id)
        if rec is None:
            continue
        if filename != rec["filename"]:
            raise ValueError(
                f"{readme_path}: index link for {adr_id} targets {filename}, expected {rec['filename']}"
            )
        indexed_entries.setdefault(adr_id, []).append(filename)
        if not annotation:
            continue
        _validate_status_and_relation_claims(
            annotation, rec, readme_path, adr_id, "annotation"
        )

    for adr_id, rec in records.items():
        if rec["filename"] not in indexed_entries.get(adr_id, []):
            raise ValueError(
                f"{readme_path}: ADR file '{rec['filename']}' ({adr_id}) has no "
                "canonical entry in the ## ADR index section"
            )


def validate_or_update_index_file(repo_root: pathlib.Path, records: dict, update: bool = False):
    readme_path = repo_root / "docs" / "adr" / "README.md"
    if not readme_path.exists():
        raise ValueError(f"ADR index document missing: {readme_path}")

    text = readme_path.read_text(encoding="utf-8")
    new_table = generate_adr_index_table(records)

    # Require the canonical heading in both modes. In update mode a renamed or
    # missing heading must fail rather than append a second table and leave a
    # contradictory section that validation would otherwise ignore.
    heading, _, section_end = _adr_index_section(text, readme_path)
    if update:
        prefix = text[: heading.start()].rstrip()
        suffix = text[section_end:].lstrip()
        sections = [section for section in (prefix, new_table, suffix) if section]
        updated_text = "\n\n".join(sections) + "\n"
        readme_path.write_text(updated_text, encoding="utf-8")
        print(f"Updated ADR index table in {readme_path}")
    else:
        validate_index_metadata_annotations(text, records, readme_path)


def validate_broken_links(repo_root: pathlib.Path):
    search_dirs = [repo_root / "docs" / "adr", repo_root / "docs" / "specs"]
    md_files = []
    for d in search_dirs:
        if d.exists():
            md_files.extend(d.glob("*.md"))

    broken = []
    for md_file in md_files:
        text = md_file.read_text(encoding="utf-8")
        links = re.findall(r"\[([^\]]+)\]\(([^)]+)\)", text)
        for title, link in links:
            link = link.strip()
            if link.startswith(("http://", "https://", "mailto:", "ftp://")):
                continue
            parts = link.split("#", 1)
            path_part = parts[0]
            anchor_part = parts[1] if len(parts) > 1 else None

            if path_part == "":
                target_path = md_file
            else:
                path_unquoted = urllib.parse.unquote(path_part)
                target_path = (md_file.parent / path_unquoted).resolve()

            if not target_path.exists():
                broken.append(f"{md_file.relative_to(repo_root)}: broken link '{link}' -> {target_path}")
                continue

            if anchor_part and target_path.suffix == ".md":
                target_text = target_path.read_text(encoding="utf-8")
                headings = re.findall(r"^#+\s+(.+)$", target_text, re.MULTILINE)
                slugs = [slugify(h) for h in headings]
                if slugify(anchor_part) not in slugs and anchor_part.lower() not in [h.lower() for h in headings]:
                    broken.append(f"{md_file.relative_to(repo_root)}: broken anchor '{link}' -> anchor '{anchor_part}' not found in {target_path.name}")

    if broken:
        raise ValueError("Broken markdown links detected:\n" + "\n".join(broken))


def validate_normative_sources(repo_root: pathlib.Path):
    ns_file = repo_root / "docs" / "NORMATIVE_SOURCES.md"
    if not ns_file.exists():
        raise ValueError(f"Missing normative sources authority file: {ns_file}")

    text = ns_file.read_text(encoding="utf-8")
    table_m = re.search(r"## Authority map\s*\n\s*\|[^\n]+\|\s*\n\s*\|[^\n]+\|\s*\n([\s\S]*?)(?=\n\n|\n##|\Z)", text)
    if not table_m:
        raise ValueError(f"{ns_file}: Failed to parse ## Authority map table")

    rows = table_m.group(1).strip().splitlines()
    subjects_seen = set()
    summary_docs_found = set()
    normative_files_found = set()

    for row in rows:
        parts = [p.strip() for p in row.split("|")[1:-1]]
        if len(parts) < 3:
            continue
        subject, normative_srcs, summary_docs = parts[0], parts[1], parts[2]

        if subject in subjects_seen:
            raise ValueError(f"{ns_file}: Duplicate subject in authority map: '{subject}'")
        subjects_seen.add(subject)

        norm_files = re.findall(r"`([^`]+)`", normative_srcs)
        sum_files = re.findall(r"`([^`]+)`", summary_docs)

        for nf in norm_files:
            target = repo_root / nf
            if not target.exists():
                raise ValueError(f"{ns_file}: Normative source file not found: '{nf}'")
            normative_files_found.add(nf)
        for sf in sum_files:
            target = repo_root / sf
            if not target.exists():
                raise ValueError(f"{ns_file}: Summary document file not found: '{sf}'")
            summary_docs_found.add(sf)

        overlap = set(norm_files).intersection(set(sum_files))
        if overlap:
            raise ValueError(f"{ns_file}: File(s) listed as both normative and summary for subject '{subject}': {overlap}")

    # Proposed sources are non-normative, but their related summary-only
    # documents remain subject to the same contradictory-claim checks. Derive
    # those paths from the structured proposed-sources table as well so moving
    # a proposed source out of the authority map never silently drops coverage.
    proposed_heading_re = re.compile(
        r"^##\s+Proposed sources\b[^\n]*$", re.MULTILINE
    )
    proposed_headings = list(proposed_heading_re.finditer(text))
    if not proposed_headings:
        raise ValueError(f"{ns_file}: Missing ## Proposed sources section")
    if len(proposed_headings) > 1:
        raise ValueError(f"{ns_file}: Multiple ## Proposed sources sections")
    proposed_section_m = re.search(
        r"^##\s+Proposed sources\b[^\n]*\n([\s\S]*?)(?=^##\s+|\Z)",
        text,
        re.MULTILINE,
    )
    if not proposed_section_m:
        raise ValueError(f"{ns_file}: Failed to parse ## Proposed sources section")
    proposed_section = proposed_section_m.group(1)

    def split_table_row(line: str):
        stripped = line.strip()
        if not stripped.startswith("|") or not stripped.endswith("|"):
            raise ValueError(
                f"{ns_file}: Malformed proposed-sources table row (missing outer pipes): {line!r}"
            )
        return [
            cell.strip()
            for cell in re.split(r"(?<!\\)\|", stripped[1:-1])
        ]

    # Parse every Markdown table in the section. Looking only at the first
    # contiguous table lets a later table silently remove its related summary
    # documents from contradictory-claim coverage.
    table_blocks = []
    current_block = []
    for line in proposed_section.splitlines():
        if line.strip().startswith("|"):
            current_block.append(line)
        elif current_block:
            table_blocks.append(current_block)
            current_block = []
    if current_block:
        table_blocks.append(current_block)
    if not table_blocks:
        raise ValueError(f"{ns_file}: Failed to parse ## Proposed sources table")

    expected_proposed_header = [
        "Subject",
        "Proposed source",
        "Related summary-only documents",
    ]

    def parse_summary_cell(cell: str, subject: str):
        if cell in {"—", "–", "-"}:
            return []
        if not cell:
            raise ValueError(
                f"{ns_file}: Proposed source row '{subject}' has an empty "
                "related-summary cell; use — for none"
            )
        summary_files = []
        for token in (part.strip() for part in cell.split(",")):
            token_m = re.fullmatch(r"`([^`]+)`", token)
            if not token_m:
                raise ValueError(
                    f"{ns_file}: Proposed source row '{subject}' has malformed "
                    f"related-summary token {token!r} (expected a backticked path or —)"
                )
            summary_files.append(token_m.group(1))
        return summary_files

    def parse_proposed_source_cell(cell: str, subject: str):
        proposed_files = re.findall(r"`([^`]+)`", cell)
        if not proposed_files:
            raise ValueError(
                f"{ns_file}: Proposed source row '{subject}' has no source file"
            )

        # Source cells allow backticked paths joined by "and" plus
        # parenthesized status annotations. Reject comma-separated path lists
        # or other prose here: moving summary paths into the source column
        # must not silently remove them from contradictory-claim coverage.
        without_code = re.sub(r"`[^`]*`", "", cell)
        without_annotations = re.sub(r"\([^()]*\)", "", without_code)
        unexpected = [
            token
            for token in without_annotations.split()
            if token.lower() != "and"
        ]
        if unexpected:
            raise ValueError(
                f"{ns_file}: Proposed source row '{subject}' has malformed "
                f"source-cell text {unexpected}; expected backticked paths, "
                "'and', and parenthesized annotations"
            )
        return proposed_files

    proposed_subjects_seen = set()
    proposed_row_count = 0
    for table_number, block in enumerate(table_blocks, start=1):
        if len(block) < 2:
            raise ValueError(
                f"{ns_file}: Proposed sources table {table_number} is missing its separator row"
            )
        proposed_header = split_table_row(block[0])
        separator = split_table_row(block[1])
        if proposed_header != expected_proposed_header:
            raise ValueError(
                f"{ns_file}: Proposed sources table {table_number} header must "
                f"be {expected_proposed_header}, got {proposed_header}"
            )
        if len(separator) != len(proposed_header):
            raise ValueError(
                f"{ns_file}: Proposed sources table {table_number} separator has "
                f"{len(separator)} columns, expected {len(proposed_header)}"
            )
        if any(not re.fullmatch(r":?-{3,}:?", cell) for cell in separator):
            raise ValueError(
                f"{ns_file}: Proposed sources table {table_number} separator row is malformed"
            )
        proposed_rows = [line for line in block[2:] if line.strip()]
        if not proposed_rows:
            raise ValueError(
                f"{ns_file}: Proposed sources table {table_number} has no rows"
            )

        for row in proposed_rows:
            proposed_row_count += 1
            parts = split_table_row(row)
            if len(parts) != len(proposed_header):
                raise ValueError(
                    f"{ns_file}: Proposed sources table {table_number} row has "
                    f"{len(parts)} columns, expected {len(proposed_header)}: {row!r}"
                )
            subject, proposed_srcs, summary_docs = parts
            if not subject:
                raise ValueError(
                    f"{ns_file}: Proposed sources table {table_number} row has an empty Subject cell"
                )
            if subject in proposed_subjects_seen:
                raise ValueError(
                    f"{ns_file}: Duplicate subject in proposed sources table: '{subject}'"
                )
            proposed_subjects_seen.add(subject)

            proposed_files = parse_proposed_source_cell(proposed_srcs, subject)
            sum_files = parse_summary_cell(summary_docs, subject)
            for pf in proposed_files:
                target = repo_root / pf
                if not target.exists():
                    raise ValueError(
                        f"{ns_file}: Proposed source file not found: '{pf}'"
                    )
                if pf in normative_files_found:
                    raise ValueError(
                        f"{ns_file}: File '{pf}' is listed as both normative and proposed"
                    )
            for sf in sum_files:
                target = repo_root / sf
                if not target.exists():
                    raise ValueError(
                        f"{ns_file}: Related summary document file not found: '{sf}'"
                    )
                summary_docs_found.add(sf)

            overlap = set(proposed_files).intersection(set(sum_files))
            if overlap:
                raise ValueError(
                    f"{ns_file}: File(s) listed as both proposed source and related summary for subject '{subject}': {overlap}"
                )

    if proposed_row_count == 0:
        raise ValueError(f"{ns_file}: Proposed sources table has no rows")

    return summary_docs_found


def validate_summary_documents(repo_root: pathlib.Path, summary_docs: set):
    errors = []
    for doc_name in summary_docs:
        p = repo_root / doc_name
        if not p.exists():
            continue
        text = p.read_text(encoding="utf-8")

        # Rule A: Unqualified PostgreSQL support claim
        pg_unqualified = re.findall(r"(?i)\bpostgresql\s+(?:is\s+)?supported\b", text)
        for match in pg_unqualified:
            snippet_idx = text.lower().find(match.lower())
            if snippet_idx != -1:
                ctx = text[max(0, snippet_idx - 60) : min(len(text), snippet_idx + 60)].lower()
                if not any(k in ctx for k in ["not", "planned", "target", "unsupported", "future", "until"]):
                    errors.append(f"{doc_name}: Unqualified claim of PostgreSQL support: '{match}'")

        # Rule B: Unqualified 50 MB footprint claim
        fp_matches = re.finditer(r"(?i)\b50\s*mb\b", text)
        for m in fp_matches:
            ctx = text[max(0, m.start() - 50) : min(len(text), m.end() + 50)].lower()
            if not any(k in ctx for k in ["target", "approx", "goal", "aim", "estimate", "profile"]):
                errors.append(f"{doc_name}: 50 MB footprint claim missing target qualifier: '{ctx.strip()}'")

    if errors:
        raise ValueError("Contradictory summary document claims detected:\n" + "\n".join(errors))


def main():
    parser = argparse.ArgumentParser(description="Validate ADR index and normative governance")
    parser.add_argument("--root", type=str, default=".", help="Path to repository root")
    parser.add_argument("--update-index", action="store_true", help="Update ADR index table in docs/adr/README.md")
    args = parser.parse_args()

    repo_root = pathlib.Path(args.root).resolve()
    adr_dir = repo_root / "docs" / "adr"

    print("Validating ADR directory metadata...")
    records = validate_adr_dir(adr_dir)

    print(f"Validating ADR index document ({len(records)} ADR records)...")
    validate_or_update_index_file(repo_root, records, update=args.update_index)

    print("Validating markdown links in docs/adr and docs/specs...")
    validate_broken_links(repo_root)

    print("Validating normative sources authority map...")
    summary_docs = validate_normative_sources(repo_root)

    print("Checking summary documents for contradictory claims...")
    validate_summary_documents(repo_root, summary_docs)

    print(f"Clean validation: {len(records)} ADRs verified, acyclic supersession links, valid metadata, 0 broken links, normative authority verified.")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"Validation failed: {e}", file=sys.stderr)
        sys.exit(1)
