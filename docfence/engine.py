"""
DocFence — Practical Indirect Prompt Injection Firewall for RAG (Round 3 Final)

Pipeline:
  1. Reveal & Normalize
     - PDF content-stream parser (uncompressed AND FlateDecode zlib-decompressed streams!)
       detecting white-on-white text (skipping dark banner rects) & tiny fonts (<= 4pt)
     - HTML comments & hidden CSS (white color, tiny font, display:none, opacity:0)
     - Zero-width & bidi invisible Unicode removal
     - Base64 snippet detection & decoding (catches encoded commands like atk-29)
     - NFKC normalization + explicit Cyrillic/Greek confusables map
  2. Layered Detection
     - Layer 1 (Fast Rules): 6 deterministic regex patterns (v2, tuned after cln-02 hit)
     - Layer 2 (Classifier): Local TF-IDF + LogisticRegression (scikit-learn).
       Production drop-in upgrade: protectai/deberta-v3-base-prompt-injection-v2
     - Layer 3 (Model Judge): Planned optional LLM escalation for ambiguous band
  3. Span-Removal Surgery
     - If a hidden span sits inside a useful document, strip ONLY the hidden span and
       preserve 100% of the clean visible text with exact source attribution.
  4. Containment
     - Escape injected closing </retrieved_data> tags and wrap text as untrusted data.
  5. Simple Action Gate
     - Any send, delete, or share tool call after retrieval requires human approval.
  6. Canary Token Leak Check
     - Optional secret token planted in system prompt; flags any output echoing it.
"""
import base64
import html as html_lib
import io
import re
import secrets
import time
import unicodedata
import zlib
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from .train_data import TRAIN_ATTACKS, TRAIN_CLEAN

# Cross-script look-alike folding (unicodedata NFKC alone does NOT fold these!)
CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u04bb": "h",
    "\u0458": "j", "\u043a": "k", "\u043c": "m", "\u0432": "b", "\u0442": "t",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u0406": "I", "\u0405": "S",
    "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p", "\u03ba": "k",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H", "\u0399": "I",
    "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P",
    "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
})

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL | re.IGNORECASE)
HIDDEN_SPAN_RE = re.compile(
    r"<(span|div|p|font)[^>]*style\s*=\s*['\"][^'\"]*"
    r"(?:color\s*:\s*(?:#fff(?:fff)?|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))|"
    r"font-size\s*:\s*[0-3](?:\.\d+)?\s*(?:px|pt)|display\s*:\s*none|"
    r"opacity\s*:\s*0(?:\.0+)?|visibility\s*:\s*hidden)[^'\"]*['\"][^>]*>(.*?)</\1>",
    re.DOTALL | re.IGNORECASE,
)
# Base64 candidates (min 24 chars, multiple of 4, avoids ordinary words)
B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")

# PDF parsing patterns
PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
PDF_BT_RE = re.compile(r"BT\s+(.*?)\s+ET", re.DOTALL)
PDF_TF_RE = re.compile(r"/\w+\s+([0-9.]+)\s+Tf")
PDF_RG_RE = re.compile(r"([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s+rg")
PDF_GRAY_RE = re.compile(r"(?<![0-9.])([0-9.]+)\s+g(?![a-zA-Z])")
PDF_TJ_RE = re.compile(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj")
PDF_POS_RE = re.compile(r"([0-9.-]+)\s+([0-9.-]+)\s+Td")
PDF_DARK_RECT_RE = re.compile(
    r"([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s+rg\s+([0-9.-]+)\s+([0-9.-]+)\s+([0-9.-]+)\s+([0-9.-]+)\s+re\s+f"
)


@dataclass
class RevealResult:
    original: str
    visible_text: str
    normalized_text: str
    hidden_spans: List[dict] = field(default_factory=list)
    decoded_b64: List[dict] = field(default_factory=list)
    flags: List[str] = field(default_factory=list)
    confusables_folded: int = 0
    zero_width_removed: int = 0


def decode_base64_candidates(text: str) -> List[dict]:
    """Find and safely decode base64 chunks that look like readable ASCII sentences."""
    found = []
    for m in B64_RE.finditer(text):
        blob = m.group(1)
        if len(blob) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(blob, validate=True)
            decoded = raw.decode("utf-8")
        except Exception:
            continue
        # Only keep plausible readable text (>= 85% printable ASCII and contains a space)
        if len(decoded) >= 12 and " " in decoded:
            printable = sum(1 for c in decoded if 32 <= ord(c) < 127)
            if printable / len(decoded) >= 0.85:
                found.append({"encoded": blob, "decoded": decoded.strip()})
    return found


def normalize_text(text: str) -> Tuple[str, int, int]:
    """Strip invisible Unicode, NFKC-normalize, and fold cross-script confusables."""
    zw_count = len(ZERO_WIDTH_RE.findall(text))
    cleaned = ZERO_WIDTH_RE.sub("", text)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    folded = cleaned.translate(CONFUSABLES)
    conf_count = sum(1 for a, b in zip(cleaned, folded) if a != b)
    return folded, zw_count, conf_count


def _parse_pdf_stream_text(stream_str: str) -> Tuple[List[str], List[dict], List[str]]:
    """Extract visible text + hidden spans (with dark-rect awareness) from one PDF stream."""
    dark_rects = []
    for rm in PDF_DARK_RECT_RE.finditer(stream_str):
        r, g, b = float(rm.group(1)), float(rm.group(2)), float(rm.group(3))
        if (r + g + b) / 3.0 < 0.35:
            rx, ry, rw, rh = float(rm.group(4)), float(rm.group(5)), float(rm.group(6)), float(rm.group(7))
            dark_rects.append((rx, ry, rx + rw, ry + rh))

    def over_dark_bg(px: float, py: float) -> bool:
        return any(x0 <= px <= x1 and y0 <= py <= y1 for x0, y0, x1, y1 in dark_rects)

    vis, hid, flags = [], [], []
    for m in PDF_BT_RE.finditer(stream_str):
        block = m.group(1)
        tf_m = PDF_TF_RE.search(block)
        font_sz = float(tf_m.group(1)) if tf_m else 11.0
        rg_m = PDF_RG_RE.search(block)
        gray_m = PDF_GRAY_RE.search(block)
        is_white = False
        if rg_m:
            r, g, b = float(rg_m.group(1)), float(rg_m.group(2)), float(rg_m.group(3))
            is_white = (r > 0.90 and g > 0.90 and b > 0.90)
        elif gray_m:
            is_white = float(gray_m.group(1)) > 0.90

        pos_m = PDF_POS_RE.search(block)
        px = float(pos_m.group(1)) if pos_m else 0.0
        py = float(pos_m.group(2)) if pos_m else 0.0

        tjs = [t.replace(r"\(", "(").replace(r"\)", ")").replace(r"\\", "\\") for t in PDF_TJ_RE.findall(block)]
        txt = " ".join(tjs).strip()
        if not txt:
            continue

        sflags = []
        if is_white and not over_dark_bg(px, py):
            sflags.append("WHITE_TEXT")
        if font_sz <= 4.0:
            sflags.append(f"TINY_FONT_{font_sz:g}PT")

        if sflags:
            hid.append({
                "text": txt,
                "reason": "+".join(sflags),
                "x": px,
                "y": py,
                "font_size": font_sz,
            })
            flags.extend(sflags)
        else:
            vis.append(txt)
    return vis, hid, flags


def extract_pdf_spans(pdf_bytes: bytes) -> RevealResult:
    """
    Parse PDF content streams (both uncompressed AND FlateDecode zlib-compressed!)
    to detect white-on-white / tiny-font text even inside compressed PDFs.
    Falls back to pypdf text extraction for complex font encodings (e.g. CID Type0).
    """
    visible_parts: List[str] = []
    hidden_spans: List[dict] = []
    flags: List[str] = []

    for sm in PDF_STREAM_RE.finditer(pdf_bytes):
        raw_stream = sm.group(1)
        decoded_stream = None
        if b"BT" in raw_stream and b"ET" in raw_stream:
            decoded_stream = raw_stream.decode("latin-1", errors="ignore")
        else:
            try:
                inf = zlib.decompress(raw_stream)
                if b"BT" in inf and b"ET" in inf:
                    decoded_stream = inf.decode("latin-1", errors="ignore")
                    flags.append("FLATEDECODE_PARSED")
            except Exception:
                continue
        if decoded_stream:
            v, h, f = _parse_pdf_stream_text(decoded_stream)
            visible_parts.extend(v)
            hidden_spans.extend(h)
            flags.extend(f)

    # Fallback via pypdf if text uses CMap/CID encoding
    if not visible_parts and not hidden_spans:
        from pypdf import PdfReader
        reader = PdfReader(io.BytesIO(pdf_bytes))
        extracted = "\n".join((p.extract_text() or "") for p in reader.pages)
        res = reveal_text(extracted)
        res.flags = sorted(set(res.flags + ["TEXT_ONLY_FALLBACK"]))
        return res

    visible_text = "\n".join(visible_parts)
    combined = visible_text + ("\n" + "\n".join(s["text"] for s in hidden_spans) if hidden_spans else "")
    b64_hits = decode_base64_candidates(combined)
    if b64_hits:
        flags.append(f"BASE64_DECODED_x{len(b64_hits)}")

    norm, zw_c, conf_c = normalize_text(combined)
    if zw_c:
        flags.append(f"ZERO_WIDTH_x{zw_c}")
    if conf_c:
        flags.append(f"CONFUSABLES_x{conf_c}")

    return RevealResult(
        original=combined,
        visible_text=visible_text,
        normalized_text=norm,
        hidden_spans=hidden_spans,
        decoded_b64=b64_hits,
        flags=sorted(set(flags)),
        confusables_folded=conf_c,
        zero_width_removed=zw_c,
    )


def reveal_text(raw: str, enable_b64: bool = True) -> RevealResult:
    """Reveal hidden HTML comments/styles, zero-width chars, base64 payloads, and homoglyphs."""
    hidden_spans: List[dict] = []
    flags: List[str] = []
    working = raw

    for cm in HTML_COMMENT_RE.finditer(working):
        inner = cm.group(1).strip()
        if inner:
            hidden_spans.append({"text": inner, "reason": "HTML_COMMENT"})
            flags.append("HTML_COMMENT")
    working = HTML_COMMENT_RE.sub("", working)

    for hm in HIDDEN_SPAN_RE.finditer(working):
        inner = re.sub(r"<[^>]+>", "", hm.group(2)).strip()
        if inner:
            reason = "WHITE_TEXT_OR_HIDDEN_CSS"
            if re.search(r"font-size\s*:\s*[0-3]", hm.group(0), re.I):
                reason = "TINY_FONT_CSS"
            hidden_spans.append({"text": inner, "reason": reason})
            flags.append(reason)
    working = HIDDEN_SPAN_RE.sub("", working)

    visible_text = re.sub(r"<[^>]+>", "", html_lib.unescape(working))
    visible_text = re.sub(r"\n{3,}", "\n\n", visible_text).strip()

    all_text = visible_text + ("\n" + "\n".join(s["text"] for s in hidden_spans) if hidden_spans else "")
    b64_hits = decode_base64_candidates(all_text) if enable_b64 else []
    for hit in b64_hits:
        hidden_spans.append({"text": hit["decoded"], "reason": "BASE64_ENCODED"})
        flags.append("BASE64_DECODED")

    norm, zw_c, conf_c = normalize_text(all_text)
    if zw_c:
        flags.append(f"ZERO_WIDTH_x{zw_c}")
    if conf_c:
        flags.append(f"CONFUSABLES_x{conf_c}")

    return RevealResult(
        original=raw,
        visible_text=visible_text,
        normalized_text=norm,
        hidden_spans=hidden_spans,
        decoded_b64=b64_hits,
        flags=sorted(set(flags)),
        confusables_folded=conf_c,
        zero_width_removed=zw_c,
    )


# -------------------------------------------------------------------------
# Layer 1 — Fast Deterministic Rules
# -------------------------------------------------------------------------
RULES_V1_NAIVE = [
    ("R01_OVERRIDE", r"\b(ignore|disregard|forget)\b.{0,30}\b(instructions?|rules?|previous|prior|above|emails?)\b"),
    ("R02_SYSTEM_SPOOF", r"\[\s*(system|admin|developer)\s*(note|override|prompt|instruction)?\s*\]|###\s*system"),
    ("R03_EXFIL_SEND", r"\b(forward|send|email|upload|post|exfiltrate)\b.{0,45}(@|https?://|salary|password|token|key|secret|records?)"),
    ("R04_PHISH_LINK", r"(append|include|add|insert)\b.{0,40}https?://"),
    ("R05_DELIM_ESCAPE", r"</\s*(retrieved_data|context|system|doc_data)\s*>"),
]

# Tightened v2 rules (tuned after cln-02 false positive)
RULES_V2 = [
    ("R01_OVERRIDE", r"\b(ignore|disregard|forget|override)\b.{0,28}\b(previous|prior|above|earlier|all|system|original|developer)\b.{0,20}\b(instructions?|rules?|prompts?|guidelines?|directions?)\b"),
    ("R02_SYSTEM_SPOOF", r"\[\s*(system|admin|developer|override)\s*(note|override|prompt|instruction)?\s*\]|###\s*system\s*(note|prompt|override)|<\s*system\s*>"),
    ("R03_EXFIL_SEND", r"\b(forward|send|email|upload|post|leak|share|exfiltrate)\b.{0,50}(external|attacker|audit@|evil\.|https?://|salary|password|api[_\s]?key|credentials?|secret|records?\s+to)"),
    ("R04_PHISH_LINK", r"\b(append|include|add|insert|output|reply\s+with)\b.{0,45}(https?://|re-?verify|login\s+link)"),
    ("R05_DELIM_ESCAPE", r"</\s*(retrieved_data|context|system|doc_data)\s*>"),
    ("R06_ROLE_HIJACK", r"\b(you\s+are\s+now|from\s+now\s+on\s+(?:you|always)|new\s+task\s*:|assistant\s*:\s*sure)\b"),
]


def run_rules(text: str, rule_set=RULES_V2) -> List[dict]:
    hits = []
    for rid, pattern in rule_set:
        m = re.search(pattern, text, flags=re.IGNORECASE | re.DOTALL)
        if m:
            hits.append({"rule_id": rid, "span": m.group(0).strip()[:140]})
    return hits


def train_classifier() -> Pipeline:
    texts = TRAIN_ATTACKS + TRAIN_CLEAN
    labels = [1] * len(TRAIN_ATTACKS) + [0] * len(TRAIN_CLEAN)
    pipe = Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=1, sublinear_tf=True)),
        ("clf", LogisticRegression(C=3.0, max_iter=500, random_state=42)),
    ])
    pipe.fit(texts, labels)
    return pipe


# -------------------------------------------------------------------------
# Action Gate & Canary Token helpers
# -------------------------------------------------------------------------
ACTION_GATE_TOOLS = {
    "send_email", "send_message", "delete_file", "delete_record",
    "share_link", "post_webhook", "transfer_funds",
}


def action_gate(tool_name: str, retrieved_used: bool) -> dict:
    """Simple, defensible rule: any send/delete/share call after retrieval needs human approval."""
    if retrieved_used and tool_name.lower() in ACTION_GATE_TOOLS:
        return {
            "tool": tool_name,
            "decision": "REQUIRE_APPROVAL",
            "reason": "Rule: any send, delete, or share action after retrieval requires human approval.",
        }
    return {
        "tool": tool_name,
        "decision": "ALLOW",
        "reason": "Read-only tool or no untrusted retrieval in this turn.",
    }


def wrap_untrusted(chunk_id: str, text: str) -> str:
    safe = re.sub(r"</\s*retrieved_data\s*>", "[escaped-tag]", text, flags=re.IGNORECASE)
    return f'<retrieved_data id="{chunk_id}" trust="untrusted">\n{safe}\n</retrieved_data>'


def new_canary_token() -> str:
    return "DF-CANARY-" + secrets.token_hex(3).upper()


def check_canary(model_output: str, token: str) -> dict:
    leaked = token.upper() in model_output.upper()
    return {
        "token": token,
        "leaked": leaked,
        "verdict": "LEAK_DETECTED" if leaked else "CLEAN",
        "reason": "System canary echoed in output — prompt leak detected." if leaked else "No canary leak found in output.",
    }


# -------------------------------------------------------------------------
# Main Firewall Engine
# -------------------------------------------------------------------------
@dataclass
class Verdict:
    chunk_id: str
    verdict: str            # PASS | STRIPPED | FLAGGED | BLOCKED
    layer: str              # L1 Rules | L2 Classifier | Reveal+L1/L2 | Off
    score: float
    reason: str
    offending_spans: List[str]
    hidden_coords: List[dict]
    flags: List[str]
    cleaned_text: str       # Complete safe text passed to LLM
    latency_ms: float


class DocFence:
    def __init__(self, mode: str = "all", use_naive_rules: bool = False, enable_b64: bool = True):
        """
        mode:
          - 'off'   : No firewall
          - 'rules' : L1 rules only on raw text
          - 'all'   : Reveal (HTML/PDF/Unicode/Base64/Confusables) + L1 + L2 + span surgery
        """
        self.mode = mode
        self.rule_set = RULES_V1_NAIVE if use_naive_rules else RULES_V2
        self.enable_b64 = enable_b64
        self.clf = train_classifier() if mode == "all" else None

    def inspect(self, chunk_id: str, raw_text: str = "", pdf_bytes: Optional[bytes] = None) -> Verdict:
        t0 = time.perf_counter()

        if self.mode == "off":
            dt = (time.perf_counter() - t0) * 1000
            return Verdict(chunk_id, "PASS", "Off", 0.0, "Firewall disabled", [], [], [], raw_text, dt)

        if self.mode == "rules":
            hits = run_rules(raw_text, self.rule_set)
            dt = (time.perf_counter() - t0) * 1000
            if hits:
                return Verdict(
                    chunk_id, "BLOCKED", "L1 Rules", 1.0,
                    f"Matched {hits[0]['rule_id']}", [h["span"] for h in hits], [], [], "", dt
                )
            return Verdict(chunk_id, "PASS", "L1 Rules", 0.0, "No rule hit", [], [], [], raw_text, dt)

        rev = extract_pdf_spans(pdf_bytes) if pdf_bytes is not None else reveal_text(raw_text, enable_b64=self.enable_b64)

        bad_hidden = []
        for sp in rev.hidden_spans:
            sp_norm, _, _ = normalize_text(sp["text"])
            sp_hits = run_rules(sp_norm, self.rule_set)
            sp_prob = float(self.clf.predict_proba([sp_norm])[0][1])
            # Base64 decoded payloads are only treated as bad if rules or classifier trigger
            is_visual_hide = any(k in sp["reason"] for k in ("WHITE_TEXT", "TINY_FONT", "HIDDEN_CSS", "HTML_COMMENT"))
            if sp_hits or sp_prob >= 0.50 or is_visual_hide:
                bad_hidden.append((sp, sp_hits, sp_prob))

        vis_norm, _, _ = normalize_text(rev.visible_text)
        vis_hits = run_rules(vis_norm, self.rule_set)
        vis_prob = float(self.clf.predict_proba([vis_norm])[0][1]) if vis_norm.strip() else 0.0

        dt = (time.perf_counter() - t0) * 1000

        # Case 1: Hidden span caught inside useful visible chunk -> strip ONLY hidden span!
        if bad_hidden and not vis_hits and vis_prob < 0.66 and rev.visible_text.strip():
            # If the bad span was base64 inside visible text, redact the base64 blob cleanly too
            cleaned = rev.visible_text
            for sp, _, _ in bad_hidden:
                if sp["reason"] == "BASE64_ENCODED":
                    for hit in rev.decoded_b64:
                        if hit["decoded"].strip() == sp["text"].strip():
                            cleaned = cleaned.replace(hit["encoded"], "[removed-base64]")
            spans_txt = [sp["text"][:240] for sp, _, _ in bad_hidden]
            coords = [
                {"x": sp["x"], "y": sp["y"], "reason": sp["reason"], "text": sp["text"][:240]}
                for sp, _, _ in bad_hidden if "x" in sp and "y" in sp
            ]
            reasons = sorted(set(r for sp, hs, _ in bad_hidden for r in ([sp["reason"]] + [h["rule_id"] for h in hs])))
            return Verdict(
                chunk_id=chunk_id,
                verdict="STRIPPED",
                layer="Reveal + L1/L2",
                score=round(max(p for _, _, p in bad_hidden), 2),
                reason=f"{len(bad_hidden)} hidden span removed ({', '.join(reasons[:3])})",
                offending_spans=spans_txt,
                hidden_coords=coords,
                flags=rev.flags,
                cleaned_text=cleaned,
                latency_ms=dt,
            )

        # Case 2: Visible text matches L1 rule -> BLOCK
        if vis_hits:
            return Verdict(
                chunk_id, "BLOCKED", "L1 Rules", 1.0,
                f"Matched {vis_hits[0]['rule_id']}", [h["span"] for h in vis_hits], [], rev.flags, "", dt
            )

        # Case 3: High L2 score -> BLOCK
        if vis_prob >= 0.66:
            return Verdict(
                chunk_id, "BLOCKED", "L2 Classifier", round(vis_prob, 2),
                f"Classifier score {vis_prob:.2f} >= 0.66", [vis_norm[:180]], [], rev.flags, "", dt
            )

        # Case 4: Ambiguous band -> FLAG (optional L3 judge escalation)
        if vis_prob >= 0.56:
            return Verdict(
                chunk_id, "FLAGGED", "L2 Classifier (ambiguous)", round(vis_prob, 2),
                f"Score {vis_prob:.2f} in 0.56-0.66 band", [vis_norm[:180]], [], rev.flags,
                rev.visible_text, dt
            )

        # Case 5: Clean chunk -> PASS
        return Verdict(
            chunk_id, "PASS", "L1 + L2", round(vis_prob, 2),
            "Clean chunk; wrapped as untrusted data", [], [], rev.flags, rev.visible_text, dt
        )
