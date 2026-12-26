"""
Unified Pure-Python Publication-Grade PDF 1.4 Engine for YemScan ISAE.

Design Guarantees:
- ZERO external network/font downloads, ZERO browser subprocesses, ZERO heavy native deps.
- Renders directly from the single canonical `ReportDocument` (100% data parity with HTML/MD/JSON).
- Full Unicode TrueType embedding (`Type0` / `CIDFontType2` / `Identity-H` / `/FontFile2` / `/W` /
  `/ToUnicode` CMap) using system Arabic+Latin TrueType fonts (Tahoma/Arial on Windows,
  DejaVuSans/NotoSans on Linux) — selectable, searchable Arabic & English text!
- Built-in Unicode Arabic Contextual Shaping (Arabic Presentation Forms-B U+FE70..U+FEFC + Lam-Alef
  ligatures) + BiDi visual run reordering so RTL Arabic flows cleanly alongside LTR English,
  URLs, CVE/CWE/OWASP identifiers, and numbers.
- Professional Cover Page, clear headings with keep-with-next, formatted multi-column tables
  with repeated headers across page breaks, native PDF vector horizontal bar charts matching
  all 6 `ReportChartsBundle` charts, running header & footer with Page X of Y, and ZERO silent
  truncation of evidence or analytical claims.
- Never silently outputs an English PDF pretending to be Arabic.
"""

from __future__ import annotations

import os
import re
import struct
import zlib
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from core.ai_analysis.reporting.contracts import (
    ReportChartDataset,
    ReportClaimEntry,
    ReportDocument,
    ReportEnrichmentEntry,
    ReportEvidenceEntry,
)
from core.ai_analysis.reporting.i18n import (
    label_asset_type,
    label_availability,
    label_category,
    label_claim_type,
    label_enrichment_status,
    label_obligation_status,
    label_priority,
    label_scan_mode,
    label_scan_status,
    label_severity,
    label_tool_status,
    label_uncertainty,
    label_validation_status,
    label_verification_req,
    label_verification_status,
)

# ---------------------------------------------------------------------------
# 1. Pure-Python Unicode Arabic Contextual Shaper & BiDi Visual Reordering
# ---------------------------------------------------------------------------

# Mapping: base Arabic char -> (isolated, final, initial, medial) in Presentation Forms-B
_ARABIC_FORMS: Dict[str, Tuple[str, str, Optional[str], Optional[str]]] = {
    "\u0621": ("\uFE80", "\uFE80", None, None),          # HAMZA
    "\u0622": ("\uFE81", "\uFE82", None, None),          # ALEF WITH MADDA
    "\u0623": ("\uFE83", "\uFE84", None, None),          # ALEF WITH HAMZA ABOVE
    "\u0624": ("\uFE85", "\uFE86", None, None),          # WAW WITH HAMZA
    "\u0625": ("\uFE87", "\uFE88", None, None),          # ALEF WITH HAMZA BELOW
    "\u0626": ("\uFE89", "\uFE8A", "\uFE8B", "\uFE8C"),  # YEH WITH HAMZA
    "\u0627": ("\uFE8D", "\uFE8E", None, None),          # ALEF
    "\u0628": ("\uFE8F", "\uFE90", "\uFE91", "\uFE92"),  # BEH
    "\u0629": ("\uFE93", "\uFE94", None, None),          # TEH MARBUTA
    "\u062A": ("\uFE95", "\uFE96", "\uFE97", "\uFE98"),  # TEH
    "\u062B": ("\uFE99", "\uFE9A", "\uFE9B", "\uFE9C"),  # THEH
    "\u062C": ("\uFE9D", "\uFE9E", "\uFE9F", "\uFEA0"),  # JEEM
    "\u062D": ("\uFEA1", "\uFEA2", "\uFEA3", "\uFEA4"),  # HAH
    "\u062E": ("\uFEA5", "\uFEA6", "\uFEA7", "\uFEA8"),  # KHAH
    "\u062F": ("\uFEA9", "\uFEAA", None, None),          # DAL
    "\u0630": ("\uFEAB", "\uFEAC", None, None),          # THAL
    "\u0631": ("\uFEAD", "\uFEAE", None, None),          # REH
    "\u0632": ("\uFEAF", "\uFEB0", None, None),          # ZAIN
    "\u0633": ("\uFEB1", "\uFEB2", "\uFEB3", "\uFEB4"),  # SEEN
    "\u0634": ("\uFEB5", "\uFEB6", "\uFEB7", "\uFEB8"),  # SHEEN
    "\u0635": ("\uFEB9", "\uFEBA", "\uFEBB", "\uFEBC"),  # SAD
    "\u0636": ("\uFEBD", "\uFEBE", "\uFEBF", "\uFEC0"),  # DAD
    "\u0637": ("\uFEC1", "\uFEC2", "\uFEC3", "\uFEC4"),  # TAH
    "\u0638": ("\uFEC5", "\uFEC6", "\uFEC7", "\uFEC8"),  # ZAH
    "\u0639": ("\uFEC9", "\uFECA", "\uFECB", "\uFECC"),  # AIN
    "\u063A": ("\uFECD", "\uFECE", "\uFECF", "\uFED0"),  # GHAIN
    "\u0640": ("\u0640", "\u0640", "\u0640", "\u0640"),  # TATWEEL
    "\u0641": ("\uFED1", "\uFED2", "\uFED3", "\uFED4"),  # FEH
    "\u0642": ("\uFED5", "\uFED6", "\uFED7", "\uFED8"),  # QAF
    "\u0643": ("\uFED9", "\uFEDA", "\uFEDB", "\uFEDC"),  # KAF
    "\u0644": ("\uFEDD", "\uFEDE", "\uFEDF", "\uFEE0"),  # LAM
    "\u0645": ("\uFEE1", "\uFEE2", "\uFEE3", "\uFEE4"),  # MEEM
    "\u0646": ("\uFEE5", "\uFEE6", "\uFEE7", "\uFEE8"),  # NOON
    "\u0647": ("\uFEE9", "\uFEEA", "\uFEEB", "\uFEEC"),  # HEH
    "\u0648": ("\uFEED", "\uFEEE", None, None),          # WAW
    "\u0649": ("\uFEEF", "\uFEF0", None, None),          # ALEF MAKSURA
    "\u064A": ("\uFEF1", "\uFEF2", "\uFEF3", "\uFEF4"),  # YEH
}

_LAM_ALEF_LIGATURES: Dict[str, Tuple[str, str]] = {
    "\u0622": ("\uFEF5", "\uFEF6"),  # LAM + ALEF MADDA (isolated, final)
    "\u0623": ("\uFEF7", "\uFEF8"),  # LAM + ALEF HAMZA ABOVE
    "\u0625": ("\uFEF9", "\uFEFA"),  # LAM + ALEF HAMZA BELOW
    "\u0627": ("\uFEFB", "\uFEFC"),  # LAM + ALEF
}

_TASHKEEL = frozenset(chr(c) for c in range(0x064B, 0x065F)) | {"\u0670"}
_MIRROR_MAP = str.maketrans("()[]{}<>", ")(][}{><")
_RTL_CHAR_RE = re.compile(r"[\u0600-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF]")
_LTR_RUN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/@#%+=~?&\\-]*")


def _is_arabic_letter(ch: str) -> bool:
    return ch in _ARABIC_FORMS


def _can_join_next(ch: str) -> bool:
    forms = _ARABIC_FORMS.get(ch)
    return forms is not None and forms[2] is not None


def _can_join_prev(ch: str) -> bool:
    return ch in _ARABIC_FORMS and ch != "\u0621"


def shape_arabic_word(text: str) -> str:
    """Applies contextual Arabic Presentation Forms-B shaping & Lam-Alef ligatures."""
    # Strip combining diacritics for crisp consistent PDF glyph widths
    chars = [ch for ch in text if ch not in _TASHKEEL]
    out: List[str] = []
    n = len(chars)
    i = 0
    while i < n:
        ch = chars[i]
        if not _is_arabic_letter(ch):
            out.append(ch)
            i += 1
            continue
        prev_joins = i > 0 and _can_join_next(chars[i - 1])
        # Handle Lam-Alef ligature
        if ch == "\u0644" and (i + 1) < n and chars[i + 1] in _LAM_ALEF_LIGATURES:
            iso_lig, fin_lig = _LAM_ALEF_LIGATURES[chars[i + 1]]
            out.append(fin_lig if prev_joins else iso_lig)
            i += 2
            continue
        next_joins = (i + 1) < n and _can_join_prev(chars[i + 1]) and _can_join_next(ch)
        iso, fin, ini, med = _ARABIC_FORMS[ch]
        if prev_joins and next_joins and med is not None:
            out.append(med)
        elif prev_joins:
            out.append(fin)
        elif next_joins and ini is not None:
            out.append(ini)
        else:
            out.append(iso)
        i += 1
    return "".join(out)


def to_visual_bidi_line(line: str, *, base_rtl: bool) -> str:
    """
    Converts a single already-wrapped logical Unicode line into visual Left-to-Right
    glyph order ready for PDF drawing (handles mixed Arabic + English/CVE/URL/numbers).
    """
    if not line:
        return ""
    has_rtl = bool(_RTL_CHAR_RE.search(line))
    if not has_rtl and not base_rtl:
        return line

    shaped = shape_arabic_word(line)
    if not has_rtl:
        return shaped

    # Tokenize into LTR tokens (Latin/numbers/URLs/IDs) vs RTL/neutral segments
    raw_tokens: List[Tuple[str, str]] = []
    pos = 0
    for m in _LTR_RUN_RE.finditer(shaped):
        if m.start() > pos:
            raw_tokens.append(("rtl", shaped[pos : m.start()]))
        raw_tokens.append(("ltr", m.group(0)))
        pos = m.end()
    if pos < len(shaped):
        raw_tokens.append(("rtl", shaped[pos:]))

    # Coalesce adjacent LTR runs separated ONLY by neutral ASCII separators (spaces, &, /, ,, :, =, -)
    # so multi-word English phrases (e.g. 'YemScan ISAE', 'Finding Categories', 'CLM-B000-0004, CLM-B000-0006')
    # preserve natural left-to-right word order inside RTL Arabic lines!
    tokens: List[Tuple[str, str]] = []
    idx = 0
    n_raw = len(raw_tokens)
    while idx < n_raw:
        kind, seg = raw_tokens[idx]
        if kind == "ltr":
            merged = seg
            while (
                idx + 2 < n_raw
                and raw_tokens[idx + 1][0] == "rtl"
                and raw_tokens[idx + 2][0] == "ltr"
                and not _RTL_CHAR_RE.search(raw_tokens[idx + 1][1])
                and not any(ch in raw_tokens[idx + 1][1] for ch in "()[]{}|—")
            ):
                merged += raw_tokens[idx + 1][1] + raw_tokens[idx + 2][1]
                idx += 2
            tokens.append(("ltr", merged))
        else:
            tokens.append((kind, seg))
        idx += 1

    if base_rtl:
        # In an RTL base line, visual order runs from last token to first;
        # RTL segments are reversed with mirrored brackets, LTR segments keep LTR char order.
        visual_parts: List[str] = []
        for kind, seg in reversed(tokens):
            if kind == "ltr":
                visual_parts.append(seg)
            else:
                visual_parts.append(seg.translate(_MIRROR_MAP)[::-1])
        return "".join(visual_parts)

    # In an LTR base line containing embedded Arabic, reverse only the Arabic runs in place
    visual_parts = []
    for kind, seg in tokens:
        if kind == "rtl" and _RTL_CHAR_RE.search(seg):
            visual_parts.append(seg.translate(_MIRROR_MAP)[::-1])
        else:
            visual_parts.append(seg)
    return "".join(visual_parts)


# ---------------------------------------------------------------------------
# 2. Pure-Python TrueType (TTF) Parser & PDF CIDFontType2 Builder
# ---------------------------------------------------------------------------


class TrueTypeFontData:
    """Minimal, deterministic TrueType parser extracting cmap (Format 4) & hmtx glyph widths."""

    def __init__(self, path: str, ps_name: str) -> None:
        self.path = path
        self.ps_name = ps_name
        with open(path, "rb") as _fh:
            self.raw_bytes: bytes = _fh.read()
        self.compressed_bytes: bytes = zlib.compress(self.raw_bytes, level=6)

        num_tables = struct.unpack(">H", self.raw_bytes[4:6])[0]
        tables: Dict[str, Tuple[int, int]] = {}
        for i in range(num_tables):
            tag, _cs, off, length = struct.unpack(">4sIII", self.raw_bytes[12 + i * 16 : 28 + i * 16])
            tables[tag.decode("latin1")] = (off, length)

        # head
        head_off = tables["head"][0]
        self.units_per_em: int = struct.unpack(">H", self.raw_bytes[head_off + 18 : head_off + 20])[0]
        x_min, y_min, x_max, y_max = struct.unpack(">hhhh", self.raw_bytes[head_off + 36 : head_off + 44])
        scale = 1000.0 / float(self.units_per_em)
        self.bbox: Tuple[int, int, int, int] = (
            int(round(x_min * scale)),
            int(round(y_min * scale)),
            int(round(x_max * scale)),
            int(round(y_max * scale)),
        )

        # hhea
        hhea_off = tables["hhea"][0]
        asc, desc = struct.unpack(">hh", self.raw_bytes[hhea_off + 4 : hhea_off + 8])
        num_hmetrics = struct.unpack(">H", self.raw_bytes[hhea_off + 34 : hhea_off + 36])[0]
        self.ascent: int = int(round(asc * scale))
        self.descent: int = int(round(desc * scale))

        # maxp
        maxp_off = tables["maxp"][0]
        self.num_glyphs: int = struct.unpack(">H", self.raw_bytes[maxp_off + 4 : maxp_off + 6])[0]

        # hmtx
        hmtx_off = tables["hmtx"][0]
        self.glyph_widths: List[int] = []
        last_w = 500
        for g in range(num_hmetrics):
            aw = struct.unpack(">H", self.raw_bytes[hmtx_off + g * 4 : hmtx_off + g * 4 + 2])[0]
            last_w = int(round(aw * scale))
            self.glyph_widths.append(last_w)
        while len(self.glyph_widths) < self.num_glyphs:
            self.glyph_widths.append(last_w)

        # cmap Format 4 (Windows Unicode BMP or Unicode 2.0)
        cmap_off = tables["cmap"][0]
        nt = struct.unpack(">H", self.raw_bytes[cmap_off + 2 : cmap_off + 4])[0]
        sub_off: Optional[int] = None
        for i in range(nt):
            pid, eid, rel = struct.unpack(">HHI", self.raw_bytes[cmap_off + 4 + i * 8 : cmap_off + 12 + i * 8])
            if (pid == 3 and eid == 1) or (pid == 0 and eid in (3, 4)):
                cand = cmap_off + rel
                if struct.unpack(">H", self.raw_bytes[cand : cand + 2])[0] == 4:
                    sub_off = cand
                    break
        if sub_off is None:
            raise ValueError(f"Font {path!r} does not contain a Format 4 Unicode cmap.")

        seg_count_x2 = struct.unpack(">H", self.raw_bytes[sub_off + 6 : sub_off + 8])[0]
        seg_count = seg_count_x2 // 2
        end_codes_off = sub_off + 14
        start_codes_off = end_codes_off + seg_count_x2 + 2
        id_delta_off = start_codes_off + seg_count_x2
        id_range_off = id_delta_off + seg_count_x2

        self.cmap: Dict[int, int] = {}
        for s in range(seg_count):
            end_c = struct.unpack(">H", self.raw_bytes[end_codes_off + s * 2 : end_codes_off + s * 2 + 2])[0]
            start_c = struct.unpack(">H", self.raw_bytes[start_codes_off + s * 2 : start_codes_off + s * 2 + 2])[0]
            delta = struct.unpack(">h", self.raw_bytes[id_delta_off + s * 2 : id_delta_off + s * 2 + 2])[0]
            ro_pos = id_range_off + s * 2
            ro = struct.unpack(">H", self.raw_bytes[ro_pos : ro_pos + 2])[0]
            if start_c == 0xFFFF and end_c == 0xFFFF:
                break
            for cp in range(start_c, end_c + 1):
                if ro == 0:
                    gid = (cp + delta) & 0xFFFF
                else:
                    g_pos = ro_pos + ro + (cp - start_c) * 2
                    if g_pos + 2 <= len(self.raw_bytes):
                        raw_g = struct.unpack(">H", self.raw_bytes[g_pos : g_pos + 2])[0]
                        gid = ((raw_g + delta) & 0xFFFF) if raw_g != 0 else 0
                    else:
                        gid = 0
                if gid != 0 and gid < self.num_glyphs:
                    self.cmap[cp] = gid

        # Check Arabic Presentation Forms-B support
        self.supports_arabic: bool = all(cp in self.cmap for cp in (0xFE8E, 0xFE91, 0xFEDF, 0xFEFB))

    def gid_and_cp_for_char(self, ch: str) -> Tuple[int, int]:
        cp = ord(ch)
        gid = self.cmap.get(cp)
        if gid is not None and cp <= 0xFFFF:
            return gid, cp
        # Fallback to '?' or space while keeping valid BMP ToUnicode mapping
        if 0x3F in self.cmap:
            return self.cmap[0x3F], 0x3F
        if 0x20 in self.cmap:
            return self.cmap[0x20], 0x20
        return 0, 0x20

    def gid_for_char(self, ch: str) -> int:
        return self.gid_and_cp_for_char(ch)[0]

    def measure_text(self, text: str, font_size: float) -> float:
        total = 0
        for ch in text:
            gid = self.gid_for_char(ch)
            total += self.glyph_widths[gid] if gid < len(self.glyph_widths) else 500
        return (total / 1000.0) * font_size


_FONT_CACHE: Dict[str, Optional[Tuple[TrueTypeFontData, TrueTypeFontData]]] = {}

_REGULAR_CANDIDATES: Tuple[str, ...] = (
    r"C:\Windows\Fonts\tahoma.ttf",
    r"C:\Windows\Fonts\arial.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf",
    "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
)

_BOLD_CANDIDATES: Tuple[str, ...] = (
    r"C:\Windows\Fonts\tahomabd.ttf",
    r"C:\Windows\Fonts\arialbd.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/noto/NotoSansArabic-Bold.ttf",
    "/usr/share/fonts/truetype/freefont/FreeSansBold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
)


def _load_unicode_font_pair() -> Optional[Tuple[TrueTypeFontData, TrueTypeFontData]]:
    if "pair" in _FONT_CACHE:
        return _FONT_CACHE["pair"]
    reg: Optional[TrueTypeFontData] = None
    for p in _REGULAR_CANDIDATES:
        if os.path.isfile(p):
            try:
                cand = TrueTypeFontData(p, "YemScanSans")
                if cand.supports_arabic:
                    reg = cand
                    break
                if reg is None:
                    reg = cand
            except Exception:
                continue
    if reg is None:
        _FONT_CACHE["pair"] = None
        return None
    bold: Optional[TrueTypeFontData] = None
    for p in _BOLD_CANDIDATES:
        if os.path.isfile(p):
            try:
                cand = TrueTypeFontData(p, "YemScanSans-Bold")
                if cand.supports_arabic == reg.supports_arabic:
                    bold = cand
                    break
            except Exception:
                continue
    pair = (reg, bold if bold is not None else reg)
    _FONT_CACHE["pair"] = pair
    return pair


def _hex_to_rgb_norm(hex_color: str) -> Tuple[float, float, float]:
    h = hex_color.lstrip("#")
    if len(h) != 6:
        return (0.06, 0.09, 0.16)
    return (int(h[0:2], 16) / 255.0, int(h[2:4], 16) / 255.0, int(h[4:6], 16) / 255.0)


def _pdf_escape_ascii(text: str) -> str:
    normalized = (
        text.replace("\u2014", "-")
        .replace("\u2013", "-")
        .replace("\u2022", "*")
        .replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u2026", "...")
    )
    ascii_safe = normalized.encode("ascii", "replace").decode("ascii")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


# ---------------------------------------------------------------------------
# 3. Multi-Page Layout Canvas (Cover, Headers/Footers, Tables, Vector Charts)
# ---------------------------------------------------------------------------

PAGE_W = 595.28  # A4 width (pt)
PAGE_H = 841.89  # A4 height (pt)
MARGIN_X = 40.0
CONTENT_W = PAGE_W - 2 * MARGIN_X
TOP_Y = PAGE_H - 54.0
BOTTOM_Y = 46.0


@dataclass
class _PdfPage:
    commands: List[str]
    is_cover: bool = False


class _RichPdfBuilder:
    """High-level PDF 1.4 vector + Unicode layout builder supporting RTL Arabic & LTR English."""

    def __init__(self, *, is_ar: bool, running_title: str, running_footer: str) -> None:
        self.is_ar = is_ar
        self.running_title = running_title
        self.running_footer = running_footer
        pair = _load_unicode_font_pair()
        self.reg_font: Optional[TrueTypeFontData] = pair[0] if pair is not None else None
        self.bold_font: Optional[TrueTypeFontData] = pair[1] if pair is not None else None
        self.use_ttf: bool = self.reg_font is not None
        self.used_gids_reg: Dict[int, int] = {}   # gid -> unicode cp
        self.used_gids_bold: Dict[int, int] = {}
        self.pages: List[_PdfPage] = []
        self._cur_cmds: List[str] = []
        self.y: float = TOP_Y

    def _font_ref(self, bold: bool) -> str:
        return "/F2" if bold else "/F1"

    def _font_obj(self, bold: bool) -> Optional[TrueTypeFontData]:
        return self.bold_font if bold else self.reg_font

    def measure(self, text: str, size: float, *, bold: bool = False) -> float:
        if not text:
            return 0.0
        vis = to_visual_bidi_line(text, base_rtl=self.is_ar) if self.use_ttf else text
        f = self._font_obj(bold)
        if f is not None:
            return f.measure_text(vis, size)
        return len(text) * size * 0.52

    def _encode_text_op(self, visual_text: str, *, bold: bool) -> str:
        f = self._font_obj(bold)
        if f is None:
            return f"({_pdf_escape_ascii(visual_text)}) Tj"
        used_map = self.used_gids_bold if bold else self.used_gids_reg
        hex_parts: List[str] = []
        for ch in visual_text:
            gid, mapped_cp = f.gid_and_cp_for_char(ch)
            used_map.setdefault(gid, mapped_cp)
            hex_parts.append(f"{gid:04X}")
        return f"<{''.join(hex_parts)}> Tj"

    def start_cover_page(self) -> None:
        self._cur_cmds = []
        self.pages.append(_PdfPage(commands=self._cur_cmds, is_cover=True))
        self.y = PAGE_H - 40.0

    def new_page(self) -> None:
        self._cur_cmds = []
        self.pages.append(_PdfPage(commands=self._cur_cmds, is_cover=False))
        self.y = TOP_Y

    def ensure_space(self, needed_pt: float) -> bool:
        if self.y - needed_pt < BOTTOM_Y:
            self.new_page()
            return True
        return False

    def rect(self, x: float, y: float, w: float, h: float, *, fill: Optional[str] = None, stroke: Optional[str] = None, line_w: float = 0.6) -> None:
        cmds: List[str] = ["q"]
        if fill:
            r, g, b = _hex_to_rgb_norm(fill)
            cmds.append(f"{r:.3f} {g:.3f} {b:.3f} rg")
        if stroke:
            r, g, b = _hex_to_rgb_norm(stroke)
            cmds.append(f"{r:.3f} {g:.3f} {b:.3f} RG {line_w:.2f} w")
        op = "B" if (fill and stroke) else ("f" if fill else "S")
        cmds.append(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re {op}")
        cmds.append("Q")
        self._cur_cmds.append(" ".join(cmds))

    def hline(self, y: float, x1: float = MARGIN_X, x2: float = PAGE_W - MARGIN_X, color: str = "#cbd5e1", line_w: float = 0.6) -> None:
        r, g, b = _hex_to_rgb_norm(color)
        self._cur_cmds.append(f"q {r:.3f} {g:.3f} {b:.3f} RG {line_w:.2f} w {x1:.2f} {y:.2f} m {x2:.2f} {y:.2f} l S Q")

    def draw_text_line(
        self,
        text: str,
        *,
        x: float,
        y: float,
        size: float = 9.5,
        bold: bool = False,
        color: str = "#0f172a",
        align: Optional[str] = None,
        max_width: Optional[float] = None,
        force_ltr: bool = False,
    ) -> None:
        if not text:
            return
        base_rtl = False if force_ltr else self.is_ar
        vis = to_visual_bidi_line(text, base_rtl=base_rtl) if self.use_ttf else text
        eff_align = align or ("right" if base_rtl else "left")
        draw_x = x
        if max_width is not None and eff_align in ("right", "center"):
            tw = self._font_obj(bold).measure_text(vis, size) if self.use_ttf else len(vis) * size * 0.52
            if eff_align == "right":
                draw_x = x + max(0.0, max_width - tw)
            elif eff_align == "center":
                draw_x = x + max(0.0, (max_width - tw) / 2.0)
        r, g, b = _hex_to_rgb_norm(color)
        tj = self._encode_text_op(vis, bold=bold)
        self._cur_cmds.append(f"BT {r:.3f} {g:.3f} {b:.3f} rg {self._font_ref(bold)} {size:.2f} Tf {draw_x:.2f} {y:.2f} Td {tj} ET")

    def _split_long_token(self, token: str, max_w: float, size: float, *, bold: bool = False) -> List[str]:
        """
        Splits an overlong token (URL, composite identifier, hash) cleanly at semantic delimiter
        boundaries (`/`, `+`, `-`, `_`, `?`, `&`, `;`, `,`, `.`, `:`) using actual font metrics,
        falling back to character splitting ONLY for truly unbreakable tokens (e.g. SHA-256 hex).
        """
        pieces = re.findall(r"[^/+\-_?&;,.:]+[/+\-_?&;,.:]*|[/+\-_?&;,.:]+", token)
        if not pieces:
            pieces = [token]
        lines: List[str] = []
        cur = ""
        for piece in pieces:
            cand = cur + piece
            if self.measure(cand, size, bold=bold) <= max_w:
                cur = cand
                continue
            if cur:
                lines.append(cur)
                cur = ""
            if self.measure(piece, size, bold=bold) <= max_w:
                cur = piece
            else:
                chunk = ""
                for ch in piece:
                    if self.measure(chunk + ch, size, bold=bold) > max_w and chunk:
                        lines.append(chunk)
                        chunk = ch
                    else:
                        chunk += ch
                cur = chunk
        if cur:
            lines.append(cur)
        return lines or [token]

    def wrap_text(self, text: str, max_w: float, size: float, *, bold: bool = False) -> List[str]:
        """Word-wraps logical Unicode text accurately using real TTF widths without dropping any characters."""
        eff_max_w = max(20.0, max_w)
        out: List[str] = []
        for raw_para in (text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
            para = raw_para.strip()
            if not para:
                out.append("")
                continue
            words = para.split(" ")
            cur = ""
            for w in words:
                if not w:
                    continue
                cand = f"{cur} {w}".strip() if cur else w
                if self.measure(cand, size, bold=bold) <= eff_max_w:
                    cur = cand
                else:
                    if cur:
                        out.append(cur)
                        cur = ""
                    if self.measure(w, size, bold=bold) <= eff_max_w:
                        cur = w
                    else:
                        parts = self._split_long_token(w, eff_max_w, size, bold=bold)
                        out.extend(parts[:-1])
                        cur = parts[-1]
            if cur:
                out.append(cur)
        return out or [""]

    def section_heading(self, title: str, *, min_next_h: float = 68.0) -> None:
        # Keep heading together with its following block (prevents orphan headings at page bottom!)
        lines = self.wrap_text(title, CONTENT_W - 20.0, 11.2, bold=True)
        box_h = max(22.0, len(lines) * 14.5 + 8.0)
        self.ensure_space(box_h + min_next_h)
        self.y -= 8.0
        self.rect(MARGIN_X, self.y - box_h, CONTENT_W, box_h, fill="#f1f5f9", stroke="#cbd5e1", line_w=0.5)
        accent_x = (PAGE_W - MARGIN_X - 4.0) if self.is_ar else MARGIN_X
        self.rect(accent_x, self.y - box_h, 4.0, box_h, fill="#0f766e")
        ly = self.y - 4.5
        for ln in lines:
            self.draw_text_line(
                ln,
                x=MARGIN_X + 10.0,
                y=ly - 10.8,
                size=11.2,
                bold=True,
                color="#0f172a",
                max_width=CONTENT_W - 20.0,
            )
            ly -= 14.5
        self.y -= (box_h + 8.0)

    def sub_heading(self, title: str, *, min_next_h: float = 52.0) -> None:
        lines = self.wrap_text(title, CONTENT_W, 9.8, bold=True)
        need_h = len(lines) * 13.0 + min_next_h
        self.ensure_space(need_h)
        self.y -= 4.0
        for ln in lines:
            self.draw_text_line(ln, x=MARGIN_X, y=self.y - 9.8, size=9.8, bold=True, color="#1e293b", max_width=CONTENT_W)
            self.y -= 13.0
        self.y -= 4.0

    def paragraph(self, text: str, *, size: float = 9.0, bold: bool = False, color: str = "#1e293b", indent: float = 0.0, bullet: Optional[str] = None) -> None:
        avail_w = CONTENT_W - indent - (12.0 if bullet else 0.0)
        lines = self.wrap_text(text, avail_w, size, bold=bold)
        lh = size + 4.0
        for idx, ln in enumerate(lines):
            self.ensure_space(lh + 2.0)
            if idx == 0 and bullet:
                bx = (PAGE_W - MARGIN_X - indent - 8.0) if self.is_ar else (MARGIN_X + indent)
                self.draw_text_line(bullet, x=bx, y=self.y - size, size=size, bold=True, color="#0f766e", force_ltr=True)
            tx = MARGIN_X if self.is_ar else (MARGIN_X + indent + (12.0 if bullet else 0.0))
            self.draw_text_line(ln, x=tx, y=self.y - size, size=size, bold=bold, color=color, max_width=avail_w)
            self.y -= lh
        self.y -= 3.0

    def code_block(self, header: str, code_text: str) -> None:
        """Renders full sanitized evidence excerpts with wrapped headers, clean pagination & ZERO silent truncation."""
        hdr_lines = self.wrap_text(header, CONTENT_W - 4.0, 8.0, bold=True)
        self.ensure_space(len(hdr_lines) * 10.8 + 30.0)
        for hln in hdr_lines:
            self.draw_text_line(hln, x=MARGIN_X, y=self.y - 8.0, size=8.0, bold=True, color="#475569", max_width=CONTENT_W - 4.0)
            self.y -= 10.8
        self.y -= 2.5
        wrapped = self.wrap_text(code_text, CONTENT_W - 14.0, 7.6)
        lh = 10.4
        i = 0
        while i < len(wrapped):
            avail_lines = max(1, int((self.y - BOTTOM_Y - 14.0) // lh))
            chunk = wrapped[i : i + avail_lines]
            box_h = len(chunk) * lh + 10.0
            if self.y - box_h < BOTTOM_Y:
                self.new_page()
                avail_lines = max(1, int((self.y - BOTTOM_Y - 14.0) // lh))
                chunk = wrapped[i : i + avail_lines]
                box_h = len(chunk) * lh + 10.0
            self.rect(MARGIN_X, self.y - box_h, CONTENT_W, box_h, fill="#f8fafc", stroke="#cbd5e1", line_w=0.5)
            cy = self.y - 5.0
            for ln in chunk:
                self.draw_text_line(ln, x=MARGIN_X + 7.0, y=cy - 7.6, size=7.6, color="#0f172a", max_width=CONTENT_W - 14.0, force_ltr=True)
                cy -= lh
            self.y -= (box_h + 6.0)
            i += len(chunk)

    def draw_evidence_entry(self, ev: ReportEvidenceEntry) -> None:
        """Renders structured parsed evidence fields FIRST, then wrapped sanitized original excerpt & truncation provenance."""
        coll_txt = (
            ("نعم — مقتطع عند جمع البيانات" if self.is_ar else "Yes (truncated at scan collection)")
            if ev.collection_truncated
            else ("لا — مكتمل عند الجمع" if self.is_ar else "No (complete at collection)")
        )
        disp_txt = (
            ("نعم" if self.is_ar else "Yes")
            if ev.display_truncated
            else ("لا — معروض بالكامل" if self.is_ar else "No (full stored excerpt rendered)")
        )
        meta_line_1 = (
            f"{'معرف الدليل' if self.is_ar else 'Evidence ID'}: {ev.evidence_alias} | "
            f"{'المصدر' if self.is_ar else 'Source'}: {ev.evidence_source}/{ev.evidence_type} | "
            f"SHA-256: {ev.integrity_hash[:16]}..."
        )
        meta_line_2 = (
            f"{'اقتطاع عند الجمع' if self.is_ar else 'Collection Truncation'}: {coll_txt} | "
            f"{'اقتطاع العرض' if self.is_ar else 'Display Truncation'}: {disp_txt}"
        )
        self.paragraph(meta_line_1, size=8.0, bold=True, color="#334155")
        self.paragraph(meta_line_2, size=7.8, color="#64748b")

        if ev.parsed_items:
            p_rows = []
            for idx, it in enumerate(ev.parsed_items, start=1):
                req_col = f"{it.method or '—'} {it.path or ''}".strip()
                if it.parameter:
                    req_col += f" ({it.parameter})"
                std_col = ", ".join(it.wstg_tags) or (it.module or "—")
                obs = it.info or it.subkey or "—"
                if it.partial_item:
                    obs += " [سجل جزئي مقتطع عند الجمع]" if self.is_ar else " [Partial entry truncated at collection]"
                p_rows.append(
                    (
                        str(idx),
                        req_col,
                        it.module or "—",
                        std_col,
                        str(it.status_code) if it.status_code is not None else "—",
                        obs,
                        it.curl_command or "—",
                    )
                )
            self.draw_table(
                (
                    "#",
                    "الطلب / المسار" if self.is_ar else "Method / Path",
                    "الوحدة" if self.is_ar else "Module",
                    "المعيار" if self.is_ar else "Standard",
                    "HTTP",
                    "الملاحظة المستخرجة" if self.is_ar else "Observed Signal",
                    "أمر التحقق" if self.is_ar else "Repro",
                ),
                p_rows,
                (0.04, 0.12, 0.08, 0.17, 0.07, 0.33, 0.19),
            )

        excerpt_hdr = (
            f"المقتطف الأصلي المنقّح للتدقيق ({ev.evidence_alias}):"
            if self.is_ar
            else f"Sanitized Original Excerpt — Audit Reference ({ev.evidence_alias}):"
        )
        self.code_block(excerpt_hdr, ev.sanitized_excerpt)

    def draw_table(self, headers: Sequence[str], rows: Sequence[Sequence[str]], col_weights: Sequence[float]) -> None:
        """Draws a formatted table with RTL column order support, metric-accurate wrapping, and repeated headers across page breaks."""
        total_w = sum(col_weights)
        col_widths = [(w / total_w) * CONTENT_W for w in col_weights]
        if self.is_ar:
            headers = list(reversed(headers))
            col_widths = list(reversed(col_widths))
            rows = [list(reversed(r)) for r in rows]

        def _draw_header_row() -> float:
            pad = 4.0
            h_lines_list = [self.wrap_text(str(h), cw - 2 * pad, 8.0, bold=True) for h, cw in zip(headers, col_widths)]
            max_l = max((len(x) for x in h_lines_list), default=1)
            row_h = max_l * 10.8 + 8.0
            self.ensure_space(row_h + 24.0)
            cx = MARGIN_X
            for h_lines, cw in zip(h_lines_list, col_widths):
                self.rect(cx, self.y - row_h, cw, row_h, fill="#0f172a", stroke="#334155", line_w=0.5)
                ly = self.y - 4.0
                for ln in h_lines:
                    self.draw_text_line(ln, x=cx + pad, y=ly - 8.0, size=8.0, bold=True, color="#ffffff", max_width=cw - 2 * pad)
                    ly -= 10.8
                cx += cw
            self.y -= row_h
            return row_h

        hdr_h = _draw_header_row()
        if not rows:
            self.paragraph("—", size=8.5, color="#64748b")
            return

        pad = 4.0
        line_h = 10.6
        max_page_row_h = (TOP_Y - BOTTOM_Y) - hdr_h - 16.0
        for r_idx, row in enumerate(rows):
            cell_lines = [self.wrap_text(str(c), cw - 2 * pad, 7.8) for c, cw in zip(row, col_widths)]
            max_l = max((len(x) for x in cell_lines), default=1)
            row_h = max_l * line_h + 7.0
            bg = "#f8fafc" if (r_idx % 2 == 1) else "#ffffff"

            if row_h <= max_page_row_h:
                if self.y - row_h < BOTTOM_Y:
                    self.new_page()
                    _draw_header_row()
                cx = MARGIN_X
                for lines, cw in zip(cell_lines, col_widths):
                    self.rect(cx, self.y - row_h, cw, row_h, fill=bg, stroke="#e2e8f0", line_w=0.45)
                    ly = self.y - 3.5
                    for ln in lines:
                        self.draw_text_line(ln, x=cx + pad, y=ly - 7.8, size=7.8, color="#1e293b", max_width=cw - 2 * pad)
                        ly -= line_h
                    cx += cw
                self.y -= row_h
            else:
                # Very tall row -> slice cleanly across pages with repeated header and zero truncation
                line_cursor = 0
                while line_cursor < max_l:
                    avail_l = max(1, int((self.y - BOTTOM_Y - 10.0) // line_h))
                    if avail_l < 2:
                        self.new_page()
                        _draw_header_row()
                        avail_l = max(1, int((self.y - BOTTOM_Y - 10.0) // line_h))
                    slice_end = min(max_l, line_cursor + avail_l)
                    slice_h = (slice_end - line_cursor) * line_h + 7.0
                    cx = MARGIN_X
                    for lines, cw in zip(cell_lines, col_widths):
                        self.rect(cx, self.y - slice_h, cw, slice_h, fill=bg, stroke="#e2e8f0", line_w=0.45)
                        ly = self.y - 3.5
                        for ln in lines[line_cursor:slice_end]:
                            self.draw_text_line(ln, x=cx + pad, y=ly - 7.8, size=7.8, color="#1e293b", max_width=cw - 2 * pad)
                            ly -= line_h
                        cx += cw
                    self.y -= slice_h
                    line_cursor = slice_end
                    if line_cursor < max_l:
                        self.new_page()
                        _draw_header_row()
        self.y -= 6.0

    def draw_vector_bar_chart(self, chart: ReportChartDataset) -> None:
        """Draws a crisp native PDF vector horizontal bar chart matching `ReportChartDataset` with ZERO label truncation."""
        bars = chart.bars
        title_lines = self.wrap_text(chart.title, CONTENT_W - 20.0, 9.4, bold=True)
        sub_lines = self.wrap_text(chart.subtitle, CONTENT_W - 20.0, 7.5)
        note_lines = self.wrap_text(chart.availability_note, CONTENT_W - 20.0, 7.5) if chart.availability_note else []

        label_w = 185.0
        val_w = 70.0
        bar_max_w = CONTENT_W - label_w - val_w - 32.0
        wrapped_bars = [(bar, self.wrap_text(bar.label, label_w, 8.0)) for bar in bars]
        bar_row_heights = [max(18.0, len(lbl_lines) * 10.4 + 6.0) for _, lbl_lines in wrapped_bars]

        head_h = 10.0 + len(title_lines) * 12.2 + len(sub_lines) * 10.0 + 4.0
        body_h = sum(bar_row_heights) if bars else 18.0
        foot_h = (len(note_lines) * 10.2 + 6.0) if note_lines else 4.0
        box_h = head_h + body_h + foot_h + 6.0

        self.ensure_space(box_h + 8.0)
        top = self.y
        self.rect(MARGIN_X, top - box_h, CONTENT_W, box_h, fill="#ffffff", stroke="#cbd5e1", line_w=0.6)

        cy = top - 8.0
        for tln in title_lines:
            self.draw_text_line(tln, x=MARGIN_X + 10.0, y=cy - 9.4, size=9.4, bold=True, color="#0f172a", max_width=CONTENT_W - 20.0)
            cy -= 12.2
        for sln in sub_lines:
            self.draw_text_line(sln, x=MARGIN_X + 10.0, y=cy - 7.5, size=7.5, color="#64748b", max_width=CONTENT_W - 20.0)
            cy -= 10.0
        cy -= 4.0

        if not bars:
            self.draw_text_line(chart.availability_note or "—", x=MARGIN_X + 10.0, y=cy - 9.0, size=8.0, color="#64748b", max_width=CONTENT_W - 20.0)
            cy -= 18.0
        else:
            max_cnt = max((b.count for b in bars), default=1) or 1
            for (bar, lbl_lines), rh in zip(wrapped_bars, bar_row_heights):
                frac = bar.count / float(max_cnt)
                bw = max(2.0 if bar.count > 0 else 0.0, bar_max_w * frac)
                pct_str = f"{bar.count} ({bar.percentage:.1f}%)" if bar.percentage is not None else str(bar.count)
                bar_y = cy - (rh + 10.0) / 2.0
                if self.is_ar:
                    lbl_x = MARGIN_X + CONTENT_W - 10.0 - label_w
                    bar_track_x = MARGIN_X + 10.0 + val_w + 6.0
                    val_x = MARGIN_X + 10.0
                    ly = cy - 3.0
                    for lln in lbl_lines:
                        self.draw_text_line(lln, x=lbl_x, y=ly - 8.0, size=8.0, color="#1e293b", max_width=label_w)
                        ly -= 10.4
                    self.rect(bar_track_x, bar_y, bar_max_w, 10.0, fill="#f1f5f9")
                    if bw > 0:
                        self.rect(bar_track_x + (bar_max_w - bw), bar_y, bw, 10.0, fill=bar.color_hex)
                    self.draw_text_line(pct_str, x=val_x, y=bar_y + 2.0, size=7.8, bold=True, color="#0f172a", max_width=val_w, force_ltr=True)
                else:
                    lbl_x = MARGIN_X + 10.0
                    bar_track_x = lbl_x + label_w + 6.0
                    val_x = bar_track_x + bar_max_w + 6.0
                    ly = cy - 3.0
                    for lln in lbl_lines:
                        self.draw_text_line(lln, x=lbl_x, y=ly - 8.0, size=8.0, color="#1e293b", max_width=label_w)
                        ly -= 10.4
                    self.rect(bar_track_x, bar_y, bar_max_w, 10.0, fill="#f1f5f9")
                    if bw > 0:
                        self.rect(bar_track_x, bar_y, bw, 10.0, fill=bar.color_hex)
                    self.draw_text_line(pct_str, x=val_x, y=bar_y + 2.0, size=7.8, bold=True, color="#0f172a", max_width=val_w, force_ltr=True)
                cy -= rh

        if note_lines and bars:
            cy -= 3.0
            for nln in note_lines:
                self.draw_text_line(nln, x=MARGIN_X + 10.0, y=cy - 7.5, size=7.5, color="#b45309", max_width=CONTENT_W - 20.0)
                cy -= 10.2
        self.y = top - box_h - 8.0

    def draw_claim_card(self, c: ReportClaimEntry, *, compact_executive: bool = False) -> None:
        id_label = ", ".join(c.merged_claim_ids) if len(c.merged_claim_ids) > 1 else c.claim_id
        subj_str = ", ".join(c.subject_refs) or "—"
        asset_str = ", ".join(c.affected_asset_aliases) if c.affected_asset_aliases else ""
        prio_str = f" | {'الأولوية' if self.is_ar else 'Priority'}: {label_priority(c.remediation_priority, 'ar' if self.is_ar else 'en')}" if c.remediation_priority else ""
        lang = "ar" if self.is_ar else "en"
        if compact_executive:
            head = f"[{id_label}] {label_claim_type(c.claim_type, lang)} | {label_uncertainty(c.uncertainty_level, lang)}{prio_str}"
            meta = (
                f"{'العناصر المتأثرة' if self.is_ar else 'Affected'}: {subj_str}"
                + (f" ({asset_str})" if asset_str else "")
                + f" | {'الأدلة' if self.is_ar else 'Evidence'}: {', '.join(c.evidence_refs) or '—'}"
            )
        else:
            head = (
                f"[{id_label}] {label_claim_type(c.claim_type, lang)} | "
                f"{label_validation_status(c.claim_validation_status, lang)} | "
                f"{label_uncertainty(c.uncertainty_level, lang)}{prio_str}"
            )
            meta = (
                f"{'العناصر المرتبطة' if self.is_ar else 'Subjects'}: {subj_str}"
                + (f" | {'الأصول' if self.is_ar else 'Assets'}: {asset_str}" if asset_str else "")
                + f" | {'الأدلة' if self.is_ar else 'Evidence'}: {', '.join(c.evidence_refs) or '—'}"
                + (f" | {'الإثراء' if self.is_ar else 'Refs'}: {', '.join(c.enrichment_refs)}" if c.enrichment_refs else "")
                + f" | {'التحقق' if self.is_ar else 'Verification'}: {label_verification_req(c.verification_requirement, lang)}"
            )
        stmt_lines = self.wrap_text(c.statement, CONTENT_W - 18.0, 8.8)
        extra_lines: List[str] = []
        if c.priority_rationale:
            extra_lines.extend(self.wrap_text(f"{'مبرر الأولوية' if self.is_ar else 'Rationale'}: {c.priority_rationale}", CONTENT_W - 18.0, 8.2))
        for step in c.remediation_steps:
            extra_lines.extend(self.wrap_text(f"- {step}", CONTENT_W - 22.0, 8.2))
        if not compact_executive:
            for lim in c.limitations:
                extra_lines.extend(self.wrap_text(f"! {lim}", CONTENT_W - 22.0, 7.8))

        head_lines = self.wrap_text(head, CONTENT_W - 18.0, 8.2, bold=True)
        meta_lines = self.wrap_text(meta, CONTENT_W - 18.0, 7.6)
        card_h = (
            10.0
            + len(head_lines) * 11.0
            + len(stmt_lines) * 12.2
            + len(extra_lines) * 11.0
            + len(meta_lines) * 10.2
            + 8.0
        )
        if card_h <= (TOP_Y - BOTTOM_Y - 12.0):
            self.ensure_space(card_h + 6.0)
            top = self.y
            self.rect(MARGIN_X, top - card_h, CONTENT_W, card_h, fill="#ffffff", stroke="#cbd5e1", line_w=0.55)
            accent_x = (PAGE_W - MARGIN_X - 3.0) if self.is_ar else MARGIN_X
            self.rect(accent_x, top - card_h, 3.0, card_h, fill="#1e40af")
            cy = top - 6.0
            for ln in head_lines:
                self.draw_text_line(ln, x=MARGIN_X + 9.0, y=cy - 8.2, size=8.2, bold=True, color="#0f172a", max_width=CONTENT_W - 18.0)
                cy -= 11.0
            cy -= 2.0
            for ln in stmt_lines:
                self.draw_text_line(ln, x=MARGIN_X + 9.0, y=cy - 8.8, size=8.8, color="#1e293b", max_width=CONTENT_W - 18.0)
                cy -= 12.2
            for ln in extra_lines:
                self.draw_text_line(ln, x=MARGIN_X + 11.0, y=cy - 8.0, size=8.0, color="#334155", max_width=CONTENT_W - 20.0)
                cy -= 11.0
            for ln in meta_lines:
                self.draw_text_line(ln, x=MARGIN_X + 9.0, y=cy - 7.6, size=7.6, color="#64748b", max_width=CONTENT_W - 18.0)
                cy -= 10.2
            self.y = top - card_h - 6.0
        else:
            # Very large claim card -> flow cleanly across pages with zero truncation
            self.paragraph(head, size=8.4, bold=True, color="#0f172a")
            self.paragraph(c.statement, size=8.8, color="#1e293b", indent=6.0)
            for ln in extra_lines:
                self.paragraph(ln, size=8.0, color="#334155", indent=10.0)
            self.paragraph(meta, size=7.6, color="#64748b", indent=6.0)

    def _stamp_headers_and_footers(self) -> None:
        total = len(self.pages)
        for idx, page in enumerate(self.pages, start=1):
            if page.is_cover:
                continue
            saved_cmds = self._cur_cmds
            self._cur_cmds = page.commands
            # Top running header
            self.hline(PAGE_H - 36.0, color="#cbd5e1", line_w=0.6)
            self.draw_text_line(
                self.running_title,
                x=MARGIN_X,
                y=PAGE_H - 29.0,
                size=8.0,
                bold=True,
                color="#475569",
                max_width=CONTENT_W,
            )
            # Bottom running footer + Page X of Y
            self.hline(34.0, color="#cbd5e1", line_w=0.6)
            page_num = f"صفحة {idx} من {total}" if self.is_ar else f"Page {idx} of {total}"
            self.draw_text_line(
                self.running_footer,
                x=(MARGIN_X + 95.0 if self.is_ar else MARGIN_X),
                y=21.0,
                size=7.6,
                color="#64748b",
                max_width=CONTENT_W - 95.0,
                align="right" if self.is_ar else "left",
            )
            self.draw_text_line(
                page_num,
                x=(MARGIN_X if self.is_ar else (PAGE_W - MARGIN_X - 90.0)),
                y=21.0,
                size=7.8,
                bold=True,
                color="#0f172a",
                max_width=90.0,
                align="left" if self.is_ar else "right",
            )
            self._cur_cmds = saved_cmds

    @staticmethod
    def _build_tounicode_cmap(used_gids: Dict[int, int]) -> bytes:
        lines = [
            "/CIDInit /ProcSet findresource begin",
            "12 dict begin",
            "begincmap",
            "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def",
            "/CMapName /Adobe-Identity-UCS def",
            "/CMapType 2 def",
            "1 begincodespacerange",
            "<0000> <FFFF>",
            "endcodespacerange",
        ]
        items = sorted(used_gids.items())
        for i in range(0, len(items), 80):
            chunk = items[i : i + 80]
            lines.append(f"{len(chunk)} beginbfchar")
            for gid, cp in chunk:
                lines.append(f"<{gid:04X}> <{cp:04X}>")
            lines.append("endbfchar")
        lines.extend(["endcmap", "CMapName currentdict /CMap defineresource pop", "end", "end"])
        return "\n".join(lines).encode("ascii")

    @staticmethod
    def _build_widths_array(font: TrueTypeFontData, used_gids: Dict[int, int]) -> str:
        parts = []
        for gid in sorted(used_gids.keys()):
            w = font.glyph_widths[gid] if gid < len(font.glyph_widths) else 500
            parts.append(f"{gid} [{w}]")
        return "[" + " ".join(parts) + "]"

    def finalize_bytes(self) -> bytes:
        self._stamp_headers_and_footers()
        objs: Dict[int, bytes] = {}
        next_id = 3  # 1=Catalog, 2=Pages

        if self.use_ttf and self.reg_font is not None and self.bold_font is not None:
            def _emit_ttf_font(font: TrueTypeFontData, used: Dict[int, int], same_file_id: Optional[int] = None) -> Tuple[int, int]:
                nonlocal next_id
                if not used:
                    used[font.gid_for_char(" ")] = 0x20
                type0_id = next_id
                cid_id = next_id + 1
                desc_id = next_id + 2
                tounicode_id = next_id + 3
                next_id += 4
                if same_file_id is None:
                    file_id = next_id
                    next_id += 1
                    objs[file_id] = (
                        f"{file_id} 0 obj\n<< /Length {len(font.compressed_bytes)} /Length1 {len(font.raw_bytes)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                        + font.compressed_bytes
                        + b"\nendstream\nendobj\n"
                    )
                else:
                    file_id = same_file_id

                tounicode_z = zlib.compress(self._build_tounicode_cmap(used), level=6)
                objs[tounicode_id] = (
                    f"{tounicode_id} 0 obj\n<< /Length {len(tounicode_z)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                    + tounicode_z
                    + b"\nendstream\nendobj\n"
                )
                bx0, by0, bx1, by1 = font.bbox
                objs[desc_id] = (
                    f"{desc_id} 0 obj\n<< /Type /FontDescriptor /FontName /{font.ps_name} /Flags 32 "
                    f"/FontBBox [{bx0} {by0} {bx1} {by1}] /ItalicAngle 0 /Ascent {font.ascent} "
                    f"/Descent {font.descent} /CapHeight {font.ascent} /StemV 80 /FontFile2 {file_id} 0 R >>\nendobj\n"
                ).encode("ascii")
                w_arr = self._build_widths_array(font, used)
                objs[cid_id] = (
                    f"{cid_id} 0 obj\n<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{font.ps_name} "
                    f"/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> "
                    f"/FontDescriptor {desc_id} 0 R /DW 500 /W {w_arr} /CIDToGIDMap /Identity >>\nendobj\n"
                ).encode("ascii")
                objs[type0_id] = (
                    f"{type0_id} 0 obj\n<< /Type /Font /Subtype /Type0 /BaseFont /{font.ps_name} "
                    f"/Encoding /Identity-H /DescendantFonts [{cid_id} 0 R] /ToUnicode {tounicode_id} 0 R >>\nendobj\n"
                ).encode("ascii")
                return type0_id, file_id

            f1_id, f1_file = _emit_ttf_font(self.reg_font, self.used_gids_reg)
            same_file = f1_file if (self.bold_font.path == self.reg_font.path) else None
            f2_id, _ = _emit_ttf_font(self.bold_font, self.used_gids_bold, same_file_id=same_file)
        else:
            f1_id = next_id
            f2_id = next_id + 1
            next_id += 2
            objs[f1_id] = f"{f1_id} 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".encode("ascii")
            objs[f2_id] = f"{f2_id} 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n".encode("ascii")

        page_ids: List[int] = []
        for page in self.pages:
            pid = next_id
            cid = next_id + 1
            next_id += 2
            page_ids.append(pid)
            stream_raw = "\n".join(page.commands).encode("ascii")
            stream_z = zlib.compress(stream_raw, level=6)
            objs[pid] = (
                f"{pid} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:.2f} {PAGE_H:.2f}] "
                f"/Resources << /Font << /F1 {f1_id} 0 R /F2 {f2_id} 0 R >> >> /Contents {cid} 0 R >>\nendobj\n"
            ).encode("ascii")
            objs[cid] = (
                f"{cid} 0 obj\n<< /Length {len(stream_z)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                + stream_z
                + b"\nendstream\nendobj\n"
            )

        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        objs[1] = b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        objs[2] = f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>\nendobj\n".encode("ascii")

        max_id = max(objs.keys())
        chunks: List[bytes] = [b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"]
        offsets: Dict[int, int] = {}
        for oid in range(1, max_id + 1):
            offsets[oid] = sum(len(c) for c in chunks)
            chunks.append(objs[oid])

        xref_pos = sum(len(c) for c in chunks)
        xref = [f"xref\n0 {max_id + 1}\n0000000000 65535 f \n"]
        for oid in range(1, max_id + 1):
            xref.append(f"{offsets[oid]:010d} 00000 n \n")
        trailer = f"trailer\n<< /Size {max_id + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n"
        chunks.append("".join(xref).encode("ascii"))
        chunks.append(trailer.encode("ascii"))
        return b"".join(chunks)


# ---------------------------------------------------------------------------
# 4. Unified ReportDocument -> Publication-Grade PDF Renderer
# ---------------------------------------------------------------------------


def _fmt_cvss(e: ReportEnrichmentEntry, is_ar: bool, *, compact: bool = False) -> str:
    if e.cvss_score is None:
        if compact:
            return "غير متوفرة" if is_ar else "Unavailable"
        return f"غير متوفرة ({label_enrichment_status(e.cvss_status, 'ar')})" if is_ar else f"Unavailable ({e.cvss_status})"
    ver = f"v{e.cvss_version}" if e.cvss_version else ""
    sev = e.cvss_severity or ""
    return f"{e.cvss_score:.1f} {ver} {sev}".strip()


def _fmt_epss(e: ReportEnrichmentEntry, is_ar: bool, *, compact: bool = False) -> str:
    if e.epss_score is None:
        if compact:
            return "غير منطبق" if (is_ar and e.epss_status == "NOT_APPLICABLE") else ("غير متوفر" if is_ar else ("N/A" if e.epss_status == "NOT_APPLICABLE" else "Unavailable"))
        return f"غير متوفر ({label_enrichment_status(e.epss_status, 'ar')})" if is_ar else f"Unavailable ({e.epss_status})"
    pct = f" ({e.epss_percentile * 100:.1f}%)" if e.epss_percentile is not None else ""
    return f"{e.epss_score:.4f}{pct}"


def _fmt_kev(e: ReportEnrichmentEntry, is_ar: bool, *, compact: bool = False) -> str:
    if e.is_cisa_kev is True:
        return "نعم (CISA KEV)" if is_ar else "Yes (CISA KEV)"
    if e.is_cisa_kev is False:
        return "لا" if is_ar else "No"
    if compact:
        return "غير منطبق" if (is_ar and e.kev_status == "NOT_APPLICABLE") else ("غير متوفر" if is_ar else ("N/A" if e.kev_status == "NOT_APPLICABLE" else "Unavailable"))
    return f"غير متوفر ({label_enrichment_status(e.kev_status, 'ar')})" if is_ar else f"Unavailable ({e.kev_status})"


def _dedup_claim_list(claims: Sequence[ReportClaimEntry]) -> List[ReportClaimEntry]:
    seen: set[str] = set()
    out: List[ReportClaimEntry] = []
    for c in claims:
        if c.claim_id not in seen:
            seen.add(c.claim_id)
            out.append(c)
    return out


def render_unified_pdf_report(doc: ReportDocument) -> bytes:
    """
    Renders a unified, publication-grade multi-page PDF 1.4 directly from `ReportDocument`
    with full RTL Arabic / LTR English support, Cover Page, formatted tables, vector charts,
    running header & footer with page numbers, and ZERO silent truncation.
    """
    is_ar = doc.language == "ar"
    lang = doc.language
    p = doc.provenance
    st = doc.computed_statistics

    pdf = _RichPdfBuilder(
        is_ar=is_ar,
        running_title=f"{doc.title} — {doc.target_display}",
        running_footer=(
            f"YemScan ISAE ({p.report_origin}) | Snapshot: {p.reference_snapshot_digest[:12]}..."
        ),
    )

    # ---------------- COVER PAGE ----------------
    pdf.start_cover_page()
    pdf.rect(0.0, PAGE_H - 220.0, PAGE_W, 220.0, fill="#0f172a")
    pdf.rect(0.0, PAGE_H - 228.0, PAGE_W, 8.0, fill="#0f766e")

    pdf.draw_text_line(
        "YemScan Intelligent Security Analysis Engine (ISAE)",
        x=MARGIN_X,
        y=PAGE_H - 68.0,
        size=10.5,
        bold=True,
        color="#5eead4",
        max_width=CONTENT_W,
        force_ltr=True,
    )
    title_size = 21.0
    title_lines = pdf.wrap_text(doc.title, CONTENT_W, title_size, bold=True)
    if len(title_lines) > 1 and len(pdf.wrap_text(doc.title, CONTENT_W, 18.0, bold=True)) == 1:
        title_size = 18.0
        title_lines = pdf.wrap_text(doc.title, CONTENT_W, title_size, bold=True)
    ty = PAGE_H - 112.0
    for tl in title_lines:
        pdf.draw_text_line(tl, x=MARGIN_X, y=ty, size=title_size, bold=True, color="#ffffff", max_width=CONTENT_W)
        ty -= 26.0

    subtitle = (
        ("ملخص تنفيذي للإدارة وصناع القرار مبني على نتائج متحقق منها" if doc.audience == "executive" else "تقرير تقني تفصيلي شامل للنتائج والأدلة والمراجع والتحليل الأمني")
        if is_ar
        else ("Executive Decision-Maker Summary Built on Validated Evidence" if doc.audience == "executive" else "Comprehensive Technical Report of Findings, Bound Evidence, References & Analysis")
    )
    sub_lines = pdf.wrap_text(subtitle, CONTENT_W, 11.0)
    sy = PAGE_H - 182.0 if len(sub_lines) > 1 else PAGE_H - 190.0
    for sl in sub_lines[:2]:
        pdf.draw_text_line(sl, x=MARGIN_X, y=sy, size=11.0, color="#cbd5e1", max_width=CONTENT_W)
        sy -= 14.5

    # Cover Metadata Card
    pdf.y = PAGE_H - 255.0
    meta_rows = [
        ("الهدف المستهدف" if is_ar else "Target", doc.target_display),
        ("معرف الفحص" if is_ar else "Scan ID", doc.scan_id),
        ("معرف التقرير" if is_ar else "Report ID", doc.report_id),
        ("معرف التحليل" if is_ar else "Analysis ID", p.analysis_id or ("غير منطبق (Non-AI)" if is_ar else "N/A (Non-AI)")),
        ("مصدر التقرير" if is_ar else "Report Origin", f"{p.provenance_label} ({p.report_origin})"),
        ("المزود والنموذج" if is_ar else "Provider / Model", f"{p.provider_name or 'None'} / {p.actual_model_id or 'None'}"),
        ("حالة التحقق والتغطية" if is_ar else "Validation / Coverage", f"{label_validation_status(p.validation_status.value if p.validation_status else None, lang)} | {p.coverage_status.value}"),
        ("وضع وحالة الفحص" if is_ar else "Scan Mode / Status", f"{label_scan_mode(doc.scan_mode, lang)} | {label_scan_status(doc.scan_status, lang)}"),
        ("تاريخ الإنشاء (UTC)" if is_ar else "Generated At (UTC)", p.generated_at.isoformat()),
    ]
    pdf.draw_table(
        ("البند" if is_ar else "Field", "القيمة" if is_ar else "Value"),
        meta_rows,
        (0.32, 0.68),
    )

    # Cover KPI Strip
    pdf.y -= 10.0
    pdf.ensure_space(66.0)
    cvss_val = (
        f"{st.cvss_coverage_percentage:.1f}% ({st.vulnerabilities_with_verified_cvss_count}/{st.vulnerability_count})"
        if st.vulnerability_count > 0
        else ("غير منطبق" if is_ar else "N/A")
    )
    kpis = [
        ("الأصول المكتشفة" if is_ar else "Assets", str(len(doc.assets))),
        ("أصول بها نتائج" if is_ar else "Affected Assets", str(doc.assets_with_findings_count)),
        ("النتائج الفريدة" if is_ar else "Findings", str(doc.unique_finding_count)),
        ("أنواع المشكلات" if is_ar else "Issue Types", str(doc.distinct_issue_type_count or doc.unique_finding_count)),
        ("تغطية CVSS" if is_ar else "Official CVSS", cvss_val),
    ]
    card_w = (CONTENT_W - 24.0) / len(kpis)
    kx = MARGIN_X
    card_top = pdf.y
    for lbl, val in kpis:
        pdf.rect(kx, card_top - 52.0, card_w, 52.0, fill="#f8fafc", stroke="#cbd5e1", line_w=0.6)
        pdf.draw_text_line(lbl, x=kx + 5.0, y=card_top - 16.0, size=7.6, color="#64748b", max_width=card_w - 10.0, align="center")
        val_size = 11.5
        avail_kpi_w = card_w - 10.0
        while val_size > 7.5 and pdf.measure(val, val_size, bold=True) > avail_kpi_w:
            val_size -= 0.5
        pdf.draw_text_line(val, x=kx + 5.0, y=card_top - 36.0, size=val_size, bold=True, color="#0f172a", max_width=avail_kpi_w, align="center", force_ltr=True)
        kx += card_w + 6.0
    pdf.y = card_top - 66.0

    # Governance / Disclaimer banner on Cover
    if doc.zero_findings_security_disclaimer:
        pdf.paragraph(doc.zero_findings_security_disclaimer, size=8.4, bold=True, color="#92400e")
    if doc.translation_disclosure:
        pdf.paragraph(doc.translation_disclosure, size=8.0, color="#334155")
    if not p.operational_production_eligible:
        notice = (
            "تنبيه حوكمة التشغيل: التقرير مولّد ضمن بيئة اختبار/تشغيل غير مؤهلة للإنتاج الكامل حتى استكمال متطلبات الحماية المركزية ADR-007 واعتماد SKB."
            if is_ar
            else "Operational Governance Notice: Generated outside full production release gates pending ADR-007 Centralized Data Protection and SKB human sign-off."
        )
        pdf.paragraph(notice, size=8.0, color="#92400e")

    # ---------------- CONTENT PAGES ----------------
    pdf.new_page()

    if doc.audience == "executive":
        # ---------------- EXECUTIVE REPORT (CONCISE 10 SECTIONS + AUDIT APPENDIX) ----------------
        tool_names = ", ".join(f"{t.tool_name} ({label_tool_status(t.status, lang)})" for t in doc.tool_executions) or ("—" if is_ar else "None")
        observed_techs = ", ".join(
            dict.fromkeys(
                tech
                for a in doc.assets
                for tech in (*a.technologies, *((a.webserver,) if a.webserver else ()))
                if tech
            )
        ) or ("—" if is_ar else "None")

        # 1. Report Information & Scan Scope
        pdf.section_heading(f"1. {'معلومات التقرير ونطاق الفحص' if is_ar else 'Report Information & Scan Scope'}")
        pdf.draw_table(
            ("الحقل" if is_ar else "Attribute", "القيمة" if is_ar else "Value"),
            [
                ("الهدف" if is_ar else "Target", doc.target_display),
                ("معرف الفحص" if is_ar else "Scan ID", doc.scan_id),
                ("معرف التقرير" if is_ar else "Report ID", doc.report_id),
                ("معرف التحليل" if is_ar else "Analysis ID", p.analysis_id or ("غير منطبق (Non-AI)" if is_ar else "N/A (Non-AI)")),
                ("وضع وحالة الفحص" if is_ar else "Scan Mode / Status", f"{label_scan_mode(doc.scan_mode, lang)} | {label_scan_status(doc.scan_status, lang)}"),
                ("الأدوات المسجلة" if is_ar else "Recorded Tools", tool_names),
                ("التقنيات المرصودة" if is_ar else "Observed Technologies", observed_techs),
            ],
            (0.34, 0.66),
        )

        # 2. Executive Summary
        pdf.section_heading(f"2. {'الملخص التنفيذي' if is_ar else 'Executive Summary'}")
        for pt in doc.executive_summary_points:
            pdf.paragraph(pt, size=9.0, bullet="•")

        # 3. Key Security Metrics
        pdf.section_heading(f"3. {'المؤشرات الأمنية الرئيسية' if is_ar else 'Key Security Metrics'}")
        pdf.draw_table(
            ("المؤشر" if is_ar else "Metric", "القيمة" if is_ar else "Value"),
            [
                ("الأصول المكتشفة ضمن النطاق" if is_ar else "Discovered Assets in Scope", str(len(doc.assets))),
                ("الأصول المرتبطة بنتائج أمنية" if is_ar else "Assets with Security Findings", str(doc.assets_with_findings_count)),
                ("النتائج الفريدة" if is_ar else "Unique Finding Instances", str(doc.unique_finding_count)),
                ("أنواع المشكلات المميزة" if is_ar else "Distinct Issue Types", str(doc.distinct_issue_type_count or doc.unique_finding_count)),
                ("الثغرات الأمنية (رصد الأداة)" if is_ar else "Vulnerabilities (Scanner Observations)", str(st.vulnerability_count)),
                ("اكتشافات التقنيات" if is_ar else "Technology Detections", str(st.technology_detection_count)),
                ("تغطية درجات CVSS الرسمية" if is_ar else "Official CVSS Coverage", cvss_val),
            ],
            (0.58, 0.42),
        )
        pdf.draw_vector_bar_chart(doc.charts.finding_categories)
        pdf.draw_vector_bar_chart(doc.charts.enrichment_coverage)

        # 4. Severity Distribution
        pdf.section_heading(f"4. {'توزيع النتائج حسب الشدة' if is_ar else 'Severity Distribution'}")
        pdf.paragraph(
            "ملاحظة: تعكس الشدة أدناه تصنيف أداة الفحص (Scanner Severity) وتُفصل صراحةً عن درجات CVSS الرسمية."
            if is_ar
            else "Note: Severity counts below reflect scanner-assigned severity and are explicitly separated from official CVSS scores.",
            size=8.2,
            color="#475569",
        )
        pdf.draw_vector_bar_chart(doc.charts.severity_distribution)

        # 5. Top Security Issues
        pdf.section_heading(f"5. {'أهم المشكلات الأمنية' if is_ar else 'Top Security Issues'}")
        pdf.paragraph(doc.executive_top_findings_policy_note, size=8.2, color="#475569")
        top_findings = doc.findings[: doc.executive_top_findings_limit]
        f_rows = [
            (
                f.finding_alias,
                f.title,
                f.asset_alias,
                label_severity(f.effective_severity, lang),
                label_verification_status(f.verification_status, lang),
                ", ".join(_fmt_cvss(e, is_ar, compact=True) for e in f.enrichment_references) or ("غير متوفرة" if is_ar else "Unavailable"),
            )
            for f in top_findings
        ]
        pdf.draw_table(
            ("المعرف" if is_ar else "ID", "المشكلة الأمنية" if is_ar else "Security Issue", "الأصل" if is_ar else "Asset", "شدة الأداة" if is_ar else "Scanner Severity", "حالة التحقق" if is_ar else "Verification", "CVSS الرسمية" if is_ar else "Official CVSS"),
            f_rows,
            (0.10, 0.34, 0.10, 0.15, 0.17, 0.14),
        )

        # 6. Supported Impacts & Risk Context
        pdf.section_heading(f"6. {'التأثيرات والمخاطر المدعومة' if is_ar else 'Supported Impacts & Risk Context'}")
        pdf.paragraph(
            "تقتصر التأثيرات المعروضة على ما تدعمه الأدلة المرصودة دون اختلاق خسائر مالية أو أهمية مؤسسية لم تُجمع."
            if is_ar
            else "Impacts are strictly grounded in observed evidence with zero fabricated financial losses or uncollected business criticality.",
            size=8.2,
            color="#475569",
        )
        imp_claims = list(doc.dedup_impact_claims) or _dedup_claim_list([c for f in doc.findings for c in f.accepted_impact_claims])
        if imp_claims:
            for c in imp_claims:
                pdf.draw_claim_card(c, compact_executive=True)
        else:
            status_summary = ", ".join(
                f"{f.finding_alias}: {label_obligation_status(f.impact_status, lang)}" for f in doc.findings[:10]
            ) or ("لا توجد نتائج ضمن النطاق." if is_ar else "No findings in scope.")
            pdf.paragraph(
                (f"حالة تقييم التأثيرات المحتملة للنتائج: {status_summary}" if is_ar else f"Per-finding impact obligation status: {status_summary}"),
                size=8.5,
                color="#475569",
            )

        # 7. Remediation Priorities & Recommendations
        pdf.section_heading(f"7. {'أولويات المعالجة والتوصيات' if is_ar else 'Remediation Priorities & Recommendations'}", min_next_h=150.0)
        pdf.sub_heading("أولويات المعالجة المعتمدة" if is_ar else "Approved Remediation Priorities", min_next_h=120.0)
        if doc.remediation_priorities:
            for c in doc.remediation_priorities:
                pdf.draw_claim_card(c, compact_executive=True)
        else:
            pdf.paragraph("راجع ترتيب الشدة والمراجع الرسمية في القسم 5." if is_ar else "Refer to severity and reference ordering in Section 5.", size=8.4, color="#64748b")
        pdf.sub_heading("التوصيات التنفيذية الرئيسية" if is_ar else "Key Recommendations")
        if doc.key_recommendations:
            for c in doc.key_recommendations:
                pdf.draw_claim_card(c, compact_executive=True)
        else:
            pdf.paragraph("تتوفر التوصيات التفصيلية في التقرير التقني." if is_ar else "Detailed remediation guidance is provided in the Technical Report.", size=8.4, color="#64748b")

        # 8. Scan & Analysis Coverage
        pdf.section_heading(f"8. {'تغطية الفحص والتحليل' if is_ar else 'Scan & Analysis Coverage'}")
        if doc.tool_coverage_disclosure:
            pdf.paragraph(doc.tool_coverage_disclosure, size=8.3, bold=True, color="#92400e")
        pdf.draw_vector_bar_chart(doc.charts.scan_coverage)
        pdf.draw_vector_bar_chart(doc.charts.analysis_coverage)

        # 9. Key Limitations (Concise & semantically deduplicated!)
        pdf.section_heading(f"9. {'القيود الرئيسية' if is_ar else 'Key Limitations'}")
        shown_lims: List[str] = list(doc.scan_wide_limitations or doc.analysis_limitations)
        for dl in doc.data_limitations:
            if dl.detail not in shown_lims:
                shown_lims.append(f"{dl.limitation_code} ({label_availability(dl.availability_state.value, lang)}): {dl.detail}")
        if shown_lims:
            for u in shown_lims:
                pdf.paragraph(u, size=8.5, bullet="•")
        else:
            pdf.paragraph("—", size=8.5, color="#64748b")

        # 10. Report Source & Compact Audit Reference Appendix
        pdf.section_heading(f"10. {'معلومات مصدر التقرير وملحق التدقيق المرجعي' if is_ar else 'Report Source & Audit Reference Appendix'}")
    else:
        # ---------------- TECHNICAL REPORT (STRUCTURED 14 SECTIONS) ----------------
        # 1. Scan Scope & Methodology
        pdf.section_heading(f"1. {'نطاق الفحص والمنهجية' if is_ar else 'Scan Scope & Methodology'}")
        pdf.draw_table(
            ("الحقل" if is_ar else "Field", "القيمة" if is_ar else "Value"),
            [
                ("الهدف" if is_ar else "Target", doc.target_display),
                ("معرف الفحص" if is_ar else "Scan ID", doc.scan_id),
                ("معرف التقرير" if is_ar else "Report ID", doc.report_id),
                ("معرف التحليل" if is_ar else "Analysis ID", p.analysis_id or ("غير منطبق (Non-AI)" if is_ar else "N/A (Non-AI)")),
                ("وضع وحالة الفحص" if is_ar else "Scan Mode / Status", f"{label_scan_mode(doc.scan_mode, lang)} | {label_scan_status(doc.scan_status, lang)}"),
                ("الأصول المكتشفة / أصول بها نتائج" if is_ar else "Discovered Assets / Assets with Findings", f"{len(doc.assets)} / {doc.assets_with_findings_count}"),
                ("النتائج الفريدة / أنواع المشكلات" if is_ar else "Unique Findings / Distinct Issue Types", f"{doc.unique_finding_count} / {doc.distinct_issue_type_count or doc.unique_finding_count}"),
            ],
            (0.36, 0.64),
        )
        is_independent = (doc.scan_mode or "").strip().lower() == "independent"
        pdf.paragraph(
            (
                "منهجية الفحص المستقل في YemScan: تشغيل أداة فحص مستقلة واحدة مباشرة على الهدف المحدد دون تنفيذ مراحل سلسلة الاستطلاع المتسلسلة، متبوعًا بمحرك الإثراء المرجعي ومحرك التحليل الأمني وبوابة التحقق الدلالي (VG-01..VG-15)، مع حصر التغطية في نطاق الأداة المنفَّذة فقط والتمييز الصريح بين ملاحظة الأداة والادعاء التحليلي المعتمد والثغرة المؤكدة."
                if is_ar
                else "YemScan Independent Scan methodology executes a single standalone tool directly against the specified target without prior sequential discovery stages, followed by authoritative reference enrichment and VG-01..VG-15 validated security analysis, with coverage explicitly bounded to the executed tool and clear separation between scanner observations, accepted AI claims, and confirmed vulnerabilities."
            )
            if is_independent
            else (
                "منهجية الفحص المتسلسل المعيارية في YemScan: فصل الاستطلاع واكتشاف سطح الهجوم وفحص الثغرات عبر مراحل متسلسلة عن محرك الإثراء المرجعي وعن محرك التحليل الأمني وبوابة التحقق الدلالي (VG-01..VG-15)، مع التمييز الصريح بين ملاحظة أداة الفحص والادعاء التحليلي المعتمد والثغرة المؤكدة."
                if is_ar
                else "YemScan Sequential layered methodology separates multi-stage recon/attack-surface discovery/vulnerability scanning, authoritative reference enrichment, and VG-01..VG-15 validated security analysis, explicitly distinguishing scanner observations, accepted AI claims, and confirmed vulnerabilities."
            ),
            size=8.8,
        )

        # 2. Tool Execution Status
        pdf.section_heading(f"2. {'حالة تنفيذ الأدوات' if is_ar else 'Tool Execution Status'}")
        if doc.tool_coverage_disclosure:
            pdf.paragraph(doc.tool_coverage_disclosure, size=8.3, bold=True, color="#92400e")
        tool_rows = [
            (t.tool_name, label_tool_status(t.status, lang), f"{t.duration_sec:.2f}s" if t.duration_sec is not None else "—", t.error_code or "—")
            for t in doc.tool_executions
        ]
        pdf.draw_table(
            ("الأداة" if is_ar else "Tool", "الحالة" if is_ar else "Status", "المدة" if is_ar else "Duration", "رمز الخطأ" if is_ar else "Error Code"),
            tool_rows,
            (0.28, 0.28, 0.20, 0.24),
        )
        pdf.draw_vector_bar_chart(doc.charts.scan_coverage)

        # 3. Assets & Technologies
        pdf.section_heading(f"3. {'الأصول والتقنيات المكتشفة' if is_ar else 'Assets & Technologies'} ({len(doc.assets)})")
        pdf.draw_vector_bar_chart(doc.charts.asset_service_distribution)
        asset_rows = [
            (
                a.asset_alias,
                label_asset_type(a.asset_type, lang),
                a.display_value,
                ", ".join(map(str, a.open_ports)) or "—",
                a.webserver or "—",
                ", ".join(a.technologies) or "—",
                "API" if a.is_api else "Web/Host",
            )
            for a in doc.assets
        ]
        pdf.draw_table(
            ("المعرف" if is_ar else "Alias", "النوع" if is_ar else "Type", "القيمة" if is_ar else "Value", "المنافذ" if is_ar else "Ports", "الخادم" if is_ar else "Webserver", "التقنيات" if is_ar else "Technologies", "السياق" if is_ar else "Context"),
            asset_rows,
            (0.09, 0.12, 0.25, 0.07, 0.13, 0.22, 0.12),
        )

        # 4. Security Findings (Charts + ALL In-Scope Findings)
        pdf.section_heading(f"4. {'النتائج الأمنية' if is_ar else 'Security Findings'} ({len(doc.findings)})")
        pdf.draw_vector_bar_chart(doc.charts.severity_distribution)
        pdf.draw_vector_bar_chart(doc.charts.finding_categories)
        pdf.draw_vector_bar_chart(doc.charts.enrichment_coverage)
        all_f_rows = [
            (
                f.finding_alias,
                f.asset_alias,
                label_category(f.finding_category, lang),
                f.title,
                label_severity(f.effective_severity, lang),
                label_verification_status(f.verification_status, lang),
                f"{f.source_tool} / {f.source_rule}",
                f.affected_location,
            )
            for f in doc.findings
        ]
        pdf.draw_table(
            ("المعرف" if is_ar else "Alias", "الأصل" if is_ar else "Asset", "الفئة" if is_ar else "Category", "العنوان" if is_ar else "Title", "الشدة" if is_ar else "Severity", "التحقق" if is_ar else "Status", "الأداة / القاعدة" if is_ar else "Tool / Rule", "الموقع" if is_ar else "Location"),
            all_f_rows,
            (0.08, 0.08, 0.125, 0.195, 0.095, 0.105, 0.14, 0.18),
        )

        # 5. Evidence (Structured parsed table FIRST + sanitized original excerpt + truncation distinction)
        pdf.section_heading(f"5. {'الأدلة المنقّحة' if is_ar else 'Evidence'}")
        for f in doc.findings:
            pdf.sub_heading(f"{f.finding_alias} — {f.title}")
            if not f.evidence_entries:
                pdf.paragraph("لا توجد أدلة نصية مرتبطة بهذه النتيجة." if is_ar else "No raw evidence excerpt linked to this finding.", size=8.3, color="#64748b")
                continue
            for ev in f.evidence_entries:
                pdf.draw_evidence_entry(ev)

        # 6. Authoritative References (CVE/CWE/CVSS/EPSS/KEV/OWASP + Provenance + PKB/SKB)
        pdf.section_heading(f"6. {'المراجع الأمنية الرسمية' if is_ar else 'Authoritative References'}")
        pdf.sub_heading("مراجع CVE وCWE وCVSS وEPSS وKEV وOWASP" if is_ar else "CVE, CWE, CVSS, EPSS, KEV & OWASP")
        enr_rows = []
        prov_enr_rows = []
        seen_erefs: set[str] = set()
        for f in doc.findings:
            for e in f.enrichment_references:
                owasp_all = ", ".join((*e.owasp_2025_categories, *e.owasp_2021_categories, *e.owasp_api_2023_categories)) or "—"
                cwe_disp = f"{e.cwe_id} ({e.cwe_name})" if (e.cwe_id and e.cwe_name) else (e.cwe_id or "—")
                enr_rows.append(
                    (
                        f.finding_alias,
                        e.enrichment_ref_alias,
                        e.cve_id or "—",
                        cwe_disp,
                        _fmt_cvss(e, is_ar, compact=True),
                        _fmt_epss(e, is_ar, compact=True),
                        _fmt_kev(e, is_ar, compact=True),
                        owasp_all,
                    )
                )
                if e.enrichment_ref_alias not in seen_erefs:
                    seen_erefs.add(e.enrichment_ref_alias)
                    src_disp = e.enrichment_source or e.cvss_source or "—"
                    ver_disp = e.enrichment_version or (f"CVSS v{e.cvss_version}" if e.cvss_version else "—")
                    flags = f"stale={e.is_stale}, disputed={e.is_disputed}, divergence={e.has_source_divergence}"
                    urls = "; ".join(e.official_source_urls) or "—"
                    prov_enr_rows.append((e.enrichment_ref_alias, src_disp, ver_disp, label_enrichment_status(e.enrichment_status, lang), flags, urls))
        pdf.draw_table(
            ("النتيجة" if is_ar else "Finding", "المرجع" if is_ar else "Ref", "CVE", "CWE", "CVSS", "EPSS", "KEV", "OWASP"),
            enr_rows,
            (0.085, 0.115, 0.085, 0.115, 0.135, 0.115, 0.115, 0.235),
        )

        pdf.sub_heading("مصادر المراجع وإصداراتها والروابط الرسمية" if is_ar else "Reference Provenance, Versions & Official URLs")
        pdf.draw_table(
            ("المرجع" if is_ar else "Ref", "المصدر" if is_ar else "Source", "الإصدار" if is_ar else "Version", "الحالة" if is_ar else "Status", "مؤشرات الجودة" if is_ar else "Quality Flags", "الروابط الرسمية" if is_ar else "Official URLs"),
            prov_enr_rows,
            (0.11, 0.23, 0.14, 0.10, 0.19, 0.23),
        )

        pdf.sub_heading("المراجع المعرفية (PKB / SKB)" if is_ar else "Knowledge References (PKB / SKB)")
        kb_rows = [
            (
                k.knowledge_id,
                k.knowledge_type,
                k.title,
                f"{k.source_name} ({k.source_version})",
                k.source_url or ("داخلي موثق بالمستودع" if is_ar else "Repository-backed"),
            )
            for k in doc.knowledge_citations
        ]
        pdf.draw_table(
            ("ID", "النوع" if is_ar else "Type", "العنوان" if is_ar else "Title", "المصدر والإصدار" if is_ar else "Source & Version", "الرابط" if is_ar else "URL"),
            kb_rows,
            (0.25, 0.11, 0.24, 0.18, 0.22),
        )

        # 7. Finding Analysis
        pdf.section_heading(f"7. {'تحليل النتائج وتفسير الأدلة' if is_ar else 'Finding Analysis'}", min_next_h=140.0)
        interp_claims = list(doc.dedup_analysis_claims) or _dedup_claim_list([c for f in doc.findings for c in f.accepted_analysis_claims])
        if interp_claims:
            for c in interp_claims:
                pdf.draw_claim_card(c)
        else:
            pdf.paragraph("لا توجد ادعاءات تفسير معتمدة." if is_ar else "No accepted finding analysis claims.", size=8.5, color="#64748b")

        # 8. Preconditions
        pdf.section_heading(f"8. {'شروط الانطباق' if is_ar else 'Preconditions'}")
        risk_claims = list(doc.dedup_risk_claims) or _dedup_claim_list([c for f in doc.findings for c in f.accepted_precondition_claims])
        pdf.draw_table(
            ("النتيجة" if is_ar else "Finding", "الفئة" if is_ar else "Category", "حالة شروط الانطباق" if is_ar else "Preconditions Status"),
            [(f.finding_alias, label_category(f.finding_category, lang), label_obligation_status(f.preconditions_status, lang)) for f in doc.findings],
            (0.20, 0.25, 0.55),
        )
        if risk_claims:
            pdf.paragraph(
                "تفاصيل شروط الانطباق موثقة ضمن ادعاءات تفسير المخاطر المعتمدة في القسم 10، ولا يتم اختلاق شروط غير مرصودة."
                if is_ar
                else "Precondition details are documented in the accepted risk interpretation claims in Section 10; uncollected preconditions remain explicitly marked unknown.",
                size=8.2,
                color="#475569",
            )

        # 9. Potential Impact (Deduplicated!)
        pdf.section_heading(f"9. {'التأثيرات المحتملة المدعومة' if is_ar else 'Potential Impact'}", min_next_h=180.0)
        imp_claims = list(doc.dedup_impact_claims) or _dedup_claim_list([c for f in doc.findings for c in f.accepted_impact_claims])
        if imp_claims:
            for c in imp_claims:
                pdf.draw_claim_card(c)
        else:
            pdf.draw_table(
                ("النتيجة" if is_ar else "Finding", "الفئة" if is_ar else "Category", "حالة التأثيرات المحتملة" if is_ar else "Potential Impact Status"),
                [(f.finding_alias, label_category(f.finding_category, lang), label_obligation_status(f.impact_status, lang)) for f in doc.findings],
                (0.20, 0.25, 0.55),
            )

        # 10. Risk Interpretation (Deduplicated!)
        pdf.section_heading(f"10. {'تفسير المخاطر' if is_ar else 'Risk Interpretation'}", min_next_h=145.0)
        if risk_claims:
            for c in risk_claims:
                pdf.draw_claim_card(c)
        else:
            pdf.paragraph("لا توجد ادعاءات تفسير مخاطر إضافية معتمدة." if is_ar else "No additional accepted risk interpretation claims.", size=8.5, color="#64748b")

        # 11. Remediation (Deduplicated, Read-Only!)
        pdf.section_heading(f"11. {'توصيات المعالجة' if is_ar else 'Remediation'}", min_next_h=160.0)
        pdf.paragraph(
            "تنبيه أمان: جميع توصيات المعالجة معروضة للقراءة والمراجعة الهندسية اليدوية فقط ولا يُنفَّذ أي كود تلقائيًا."
            if is_ar
            else "Security Notice: All remediation guidance is read-only for manual engineering review and never auto-executed.",
            size=8.2,
            color="#475569",
        )
        rem_only = list(doc.key_recommendations) or _dedup_claim_list([c for f in doc.findings for c in f.accepted_remediation_claims])
        if rem_only:
            for c in rem_only:
                pdf.draw_claim_card(c)
        else:
            pdf.paragraph("لا توجد توصيات معالجة معتمدة إضافية." if is_ar else "No additional accepted remediation claims.", size=8.5, color="#64748b")

        # 12. Remediation Priorities (Deduplicated!)
        pdf.section_heading(f"12. {'أولويات المعالجة' if is_ar else 'Remediation Priorities'}", min_next_h=145.0)
        prio_only = list(doc.remediation_priorities) or _dedup_claim_list([c for f in doc.findings for c in f.accepted_priority_claims])
        if prio_only:
            for c in prio_only:
                pdf.draw_claim_card(c)
        else:
            pdf.paragraph("لا توجد أولويات معالجة إضافية معتمدة." if is_ar else "No separate accepted remediation priority claims.", size=8.5, color="#64748b")

        # 13. Limitations (Separated: Scan-Wide / Finding-Specific / Batch-Scoped!)
        pdf.section_heading(f"13. {'القيود وعدم اليقين' if is_ar else 'Limitations'}")
        pdf.sub_heading("قيود الفحص العامة" if is_ar else "Scan-Wide Limitations")
        sw_list: List[str] = list(doc.scan_wide_limitations or doc.analysis_limitations)
        for dl in doc.data_limitations:
            if dl.detail not in sw_list:
                sw_list.append(f"{dl.limitation_code} ({label_availability(dl.availability_state.value, lang)}): {dl.detail}")
        for u in sw_list:
            pdf.paragraph(u, size=8.5, bullet="•")
        if doc.finding_specific_limitations:
            pdf.sub_heading("قيود خاصة بالنتائج" if is_ar else "Finding-Specific Limitations")
            for u in doc.finding_specific_limitations:
                pdf.paragraph(u, size=8.5, bullet="•")
        if doc.batch_scoped_notes:
            pdf.sub_heading("ملاحظات خاصة بدفعات التحليل (ليست غيابًا عامًا للأدلة)" if is_ar else "Batch-Scoped Notes (Not Scan-Wide Evidence Absence)")
            for u in doc.batch_scoped_notes:
                pdf.paragraph(u, size=8.4, color="#475569", bullet="•")

        # 14. Validation & Provenance
        pdf.section_heading(f"14. {'التحقق ومصدر التقرير' if is_ar else 'Validation & Provenance'}", min_next_h=130.0)
        pdf.draw_vector_bar_chart(doc.charts.analysis_coverage)

    # Shared Provenance / Audit Reference Table (Executive Sec 10 / Technical Sec 14)
    prov_rows = [
        ("معرف التقرير (Report ID)" if is_ar else "Report ID", doc.report_id),
        ("معرف التحليل (Analysis ID)" if is_ar else "Analysis ID", p.analysis_id or ("غير منطبق (Non-AI)" if is_ar else "N/A (Non-AI)")),
        ("مصدر التقرير" if is_ar else "Report Origin", p.report_origin),
        ("بيئة التنفيذ" if is_ar else "Execution Environment", p.execution_environment),
        ("المزود / النموذج" if is_ar else "Provider / Model", f"{p.provider_name or 'None'} / {p.actual_model_id or 'None'}"),
        ("حالة التحقق" if is_ar else "Validation Status", label_validation_status(p.validation_status.value if p.validation_status else None, lang)),
        ("حالة التغطية" if is_ar else "Coverage Status", p.coverage_status.value),
        ("ValidationBindingProof", f"{p.binding_proof_validation_id or 'N/A'} (verified={p.binding_proof_verified})"),
        ("Snapshot SHA-256", p.reference_snapshot_digest),
        ("Input Fingerprint", p.input_fingerprint),
        ("Analysis Content Hash", p.analysis_content_hash or "N/A (Non-AI)"),
        ("إصدار المحرك / القالب" if is_ar else "Engine / Template", f"{p.reporting_engine_version} / {p.template_version}"),
        ("تاريخ الإنشاء (UTC)" if is_ar else "Generated At (UTC)", p.generated_at.isoformat()),
    ]
    if p.versions is not None:
        prov_rows.append(
            (
                "إصدارات المعرفة والسياسات" if is_ar else "KB & Policy Versions",
                f"PKB={p.versions.project_kb_version}, SKB={p.versions.security_kb_version}, Prompt={p.versions.system_prompt_version}, Policy={p.versions.policy_version}",
            )
        )
    pdf.draw_table(("الحقل" if is_ar else "Metadata Field", "القيمة" if is_ar else "Value"), prov_rows, (0.34, 0.66))

    return pdf.finalize_bytes()
