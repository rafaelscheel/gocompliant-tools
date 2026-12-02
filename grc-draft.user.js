// ==UserScript==
// @name         GRC-Tool finding importer (draft only)
// @namespace    gocompliant-auto-submission
// @version      0.1.0
// @description  Fill ISMS Security Issues from a findings CSV and save them as drafts.
// @match        https://grct.[CUSTOMER].ch/*
// @run-at       document-idle
// @grant        none
// ==/UserScript==


/* ---- src/parse-csv.js ---- */
(function(){
/*
 * A small RFC 4180 reader, written for files that come out of Excel.
 *
 * It handles what spreadsheets actually produce: a UTF-8 byte order mark, a
 * semicolon or tab delimiter as well as a comma, quoted fields containing the
 * delimiter or line breaks, doubled quotes, and CRLF endings.
 */

'use strict';

function CsvError(message) {
  var e = new Error(message);
  e.name = 'CsvError';
  return e;
}

/*
 * Picks the delimiter by counting candidates outside quoted regions in the
 * first line. Excel writes ";" wherever the decimal separator is a comma, so
 * guessing "," unconditionally would read a whole row as one field.
 */
function detectDelimiter(text) {
  var candidates = [',', ';', '\t'];
  var counts = { ',': 0, ';': 0, '\t': 0 };
  var inQuotes = false;

  for (var i = 0; i < text.length; i++) {
    var ch = text.charAt(i);
    if (ch === '"') {
      if (inQuotes && text.charAt(i + 1) === '"') i++;
      else inQuotes = !inQuotes;
      continue;
    }
    if (!inQuotes) {
      if (ch === '\n') break;
      if (counts[ch] !== undefined) counts[ch]++;
    }
  }

  var best = ',';
  var bestCount = 0;
  candidates.forEach(function (c) {
    if (counts[c] > bestCount) {
      best = c;
      bestCount = counts[c];
    }
  });
  return best;
}

function parseCsv(text, options) {
  var opts = options || {};
  if (typeof text !== 'string') throw CsvError('Expected text to parse.');

  // Excel prefixes UTF-8 files with a byte order mark; left in place it would
  // become part of the first column's name.
  if (text.charAt(0) === '﻿') text = text.slice(1);
  if (text.trim() === '') throw CsvError('The file is empty.');

  var delimiter = opts.delimiter || detectDelimiter(text);
  var rows = [];
  var row = [];
  var field = '';
  var inQuotes = false;
  var i = 0;
  var line = 1;
  var fieldStartedAtLine = 1;

  function endField() {
    row.push(field);
    field = '';
    fieldStartedAtLine = line;
  }

  function endRow() {
    endField();
    rows.push(row);
    row = [];
  }

  while (i < text.length) {
    var ch = text.charAt(i);

    if (inQuotes) {
      if (ch === '"') {
        if (text.charAt(i + 1) === '"') {
          field += '"';
          i += 2;
          continue;
        }
        inQuotes = false;
        i++;
        continue;
      }
      if (ch === '\r') {
        // normalise CRLF inside a quoted cell
        if (text.charAt(i + 1) === '\n') i++;
        field += '\n';
        line++;
        i++;
        continue;
      }
      if (ch === '\n') line++;
      field += ch;
      i++;
      continue;
    }

    if (ch === '"') {
      if (field.trim() !== '') {
        throw CsvError('Line ' + line + ': a quote may only open a field, not appear inside one.');
      }
      field = '';
      inQuotes = true;
      i++;
      continue;
    }

    if (ch === delimiter) {
      endField();
      i++;
      continue;
    }

    if (ch === '\r' || ch === '\n') {
      if (ch === '\r' && text.charAt(i + 1) === '\n') i++;
      line++;
      endRow();
      i++;
      continue;
    }

    field += ch;
    i++;
  }

  if (inQuotes) {
    throw CsvError('A quoted field opened on line ' + fieldStartedAtLine + ' is never closed.');
  }
  if (field !== '' || row.length) endRow();

  // Drop rows that are entirely empty — trailing newlines and spacer rows.
  rows = rows.filter(function (r) {
    return r.some(function (c) { return c.trim() !== ''; });
  });

  if (!rows.length) throw CsvError('The file has no rows.');

  return { rows: rows, delimiter: delimiter };
}

/* Rows keyed by column name, with the header row consumed. */
function parseCsvTable(text, options) {
  var parsed = parseCsv(text, options);
  var header = parsed.rows[0].map(function (h) { return h.trim(); });

  var seen = {};
  header.forEach(function (name, index) {
    if (name === '') {
      throw CsvError('Column ' + (index + 1) + ' has no name in the header row.');
    }
    var key = name.toLowerCase();
    if (seen[key]) {
      throw CsvError('Two columns are both named "' + name + '".');
    }
    seen[key] = true;
  });

  var records = [];
  for (var r = 1; r < parsed.rows.length; r++) {
    var cells = parsed.rows[r];
    if (cells.length !== header.length) {
      throw CsvError(
        'Row ' + r + ' has ' + cells.length + ' field(s) but the header has ' + header.length +
          '. A stray delimiter or an unclosed quote is the usual cause.'
      );
    }
    var record = {};
    header.forEach(function (name, index) {
      record[name] = cells[index];
    });
    records.push({ record: record, rowNumber: r });
  }

  if (!records.length) throw CsvError('The file has a header row but no findings.');

  return { header: header, records: records, delimiter: parsed.delimiter };
}

/*
 * Writes a CSV the same reader can read back: the delimiter, a quote or a line
 * break inside a value quotes the whole field and doubles the quotes, and the
 * lines end CRLF, which is what RFC 4180 asks for and what Excel expects.
 */
function toCsv(records, columns, delimiter) {
  var d = delimiter || ',';

  function cell(value) {
    var s = value == null ? '' : String(value);
    if (s.indexOf(d) !== -1 || s.indexOf('"') !== -1 || /[\r\n]/.test(s)) {
      return '"' + s.replace(/"/g, '""') + '"';
    }
    return s;
  }

  var lines = [columns.map(cell).join(d)];
  records.forEach(function (r) {
    lines.push(columns.map(function (c) { return cell(r[c]); }).join(d));
  });
  return lines.join('\r\n') + '\r\n';
}

var api = {
  parseCsv: parseCsv,
  parseCsvTable: parseCsvTable,
  detectDelimiter: detectDelimiter,
  toCsv: toCsv,
};

if (typeof module !== 'undefined' && module.exports) module.exports = api;
if (typeof window !== 'undefined') window.GrcCsv = api;

})();

/* ---- src/parse-finding.js ---- */
(function(){
/*
 * Parses a plain-text finding file into the field values the GRC-Tool expects.
 *
 * The format is a short header of "key: value" lines, then one or more
 * "# Section" blocks that become the Beschreibung (description) HTML.
 *
 * Everything here is pure: no network, no DOM. See README.md for the format.
 */

'use strict';

var SEVERITIES = ['SEV_VERY_LOW', 'SEV_LOW', 'SEV_MEDIUM', 'SEV_HIGH', 'SEV_CRITICAL'];

var HANDLINGS = [
  'IHA_NOT_YET_DETERMINED',
  'IHA_AVOID',
  'IHA_REDUCE',
  'IHA_ACCEPT',
  'IHA_TRANSFER',
];

/*
 * The form's "Identifikationsquelle" dropdown — what identified the finding.
 * Read off the real page, and kept as a guard so a typo fails here instead of
 * silently filing a draft with the wrong source.
 */
var CATEGORIES = [
  'RSO_ARCHITECTURE',
  'RSO_INTERNAL_AUDIT',
  'RSO_ISMS_COMPLIANCE',
  'RSO_ISO_AUDIT_EXTERN',
  'RSO_IT_AUDIT',
  'RSO_OTHER',
  'RSO_OT_AUDIT',
  'RSO_OT_VUMA',
  'RSO_RISK_TALK',
  'RSO_SECURITY_EVENT',
  'RSO_SELF_IDENTIFIED',
  'RSO_SELF_IDENTIFIED_PROCESS',
  'RSO_SELF_IDENTIFIED_RBRI',
  'RSO_TPRM',
  'RSO_VUMA',
];

/*
 * Identifikationsquelle, as the dropdown labels each value. Shown in the dry
 * run so what will be filed is readable rather than an enum name.
 */
var CATEGORY_LABELS = {
  RSO_ARCHITECTURE: 'Architecture & Security Board',
  RSO_INTERNAL_AUDIT: 'Internal Audit',
  RSO_ISMS_COMPLIANCE: 'ISMS Compliance',
  RSO_ISO_AUDIT_EXTERN: 'Externes ISO27001 Audit',
  RSO_IT_AUDIT: 'IT-Audit',
  RSO_OTHER: 'Andere',
  RSO_OT_AUDIT: 'OT-Audit',
  RSO_OT_VUMA: 'OT/CT Vulnerability Management',
  RSO_RISK_TALK: 'Risk Talk',
  RSO_SECURITY_EVENT: 'Sicherheitsereignis',
  RSO_SELF_IDENTIFIED: 'Self-Identified',
  RSO_SELF_IDENTIFIED_PROCESS: 'Self-Identified Prozess-Analyse',
  RSO_SELF_IDENTIFIED_RBRI: 'Self-Identified RbRI',
  RSO_TPRM: 'Third Party Risk Management',
  RSO_VUMA: 'IT Vulnerability Management',
};

/*
 * Everything this tool files comes out of an IT audit, so the
 * Identifikationsquelle is always "IT-Audit" unless a finding says otherwise.
 * It used to be left at whatever the form prefilled, which is blank.
 */
var DEFAULT_CATEGORY = 'RSO_IT_AUDIT';

var KNOWN_KEYS = ['title', 'severity', 'handling', 'due', 'owner', 'ou', 'category', 'assets', 'assetsearch'];

/*
 * Keys that may never be inherited from a bundle's defaults block. Who owns a
 * finding, which unit it sits in and which systems it affects are specific to
 * one finding; inheriting them silently is how a batch ends up filed against
 * the wrong person or the wrong hosts.
 */
var PER_FINDING_KEYS = ['title', 'owner', 'ou', 'assets', 'assetsearch'];

function ParseError(message) {
  var e = new Error(message);
  e.name = 'ParseError';
  return e;
}

/*
 * The GRC description is HTML, so a cell may carry markup. Everything is
 * escaped first and only a known set of tags is restored, which keeps the
 * result safe whatever the cell held and drops any attributes along the way.
 */
var ALLOWED_TAGS = ['p', 'br', 'strong', 'b', 'em', 'i', 'u', 'ul', 'ol', 'li'];

function sanitizeHtml(raw) {
  var text = String(raw);
  var out = '';
  var i = 0;
  var tag = /^<(\/?)([a-zA-Z][a-zA-Z0-9]*)(?:\s[^>]*)?>/;
  var entity = /^&(#\d+|#x[0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]*);/;

  while (i < text.length) {
    var ch = text.charAt(i);

    if (ch === '<') {
      var m = tag.exec(text.slice(i));
      if (m && ALLOWED_TAGS.indexOf(m[2].toLowerCase()) !== -1) {
        out += '<' + m[1] + m[2].toLowerCase() + '>';
        i += m[0].length;
        continue;
      }
      out += '&lt;';
      i++;
      continue;
    }

    if (ch === '>') {
      out += '&gt;';
      i++;
      continue;
    }

    if (ch === '&') {
      // An escape that is already well formed is left alone; re-escaping it is
      // what turned a <secret> placeholder into a visible &lt;secret&gt;.
      var e = entity.exec(text.slice(i));
      if (e) {
        out += e[0];
        i += e[0].length;
        continue;
      }
      out += '&amp;';
      i++;
      continue;
    }

    out += ch;
    i++;
  }
  return out;
}

function looksLikeHtml(raw) {
  return /<\s*(p|ul|ol|li|br|strong|em|u)\b[^>]*>/i.test(raw);
}

/*
 * Several asset searches can sit in one cell, separated by ";":
 *
 *   asset search: example; mandates ; example-org
 *   -> ["example", "mandates", "example-org"]
 *
 * One finding often spans hosts that no single search string reaches, and
 * each search is run on its own in the picker. Blank terms are dropped, so a
 * trailing ";" is harmless.
 *
 * In a semicolon-delimited CSV the cell has to be quoted, or the spreadsheet
 * splits it into columns before this ever sees it.
 */
function splitSearches(raw) {
  if (raw == null) return [];
  return String(raw)
    .split(';')
    .map(function (part) { return part.replace(/\s+/g, ' ').trim(); })
    .filter(function (part) { return part !== ''; });
}

/*
 * Prepends a project prefix to a title, as in "(RT-EXAMPLE) Log Files Readable".
 *
 * Idempotent: a title that already carries the prefix is returned untouched,
 * because a CSV converted with one in place is imported with the same one set.
 * "Already carries it" means the prefix sits at the front followed by a space
 * or nothing at all, so a prefix of "(RT-A)" does not match a title beginning
 * "(RT-ABC)".
 *
 * An empty prefix returns the title byte for byte, not even trimmed.
 */
function applyTitlePrefix(title, prefix) {
  var p = String(prefix == null ? '' : prefix).replace(/\s+/g, ' ').trim();
  if (p === '') return title;

  var t = String(title == null ? '' : title).trim();
  if (t === '') return title;

  var normalised = t.replace(/\s+/g, ' ').toLowerCase();
  var needle = p.toLowerCase();
  if (normalised.indexOf(needle) === 0) {
    var next = normalised.charAt(needle.length);
    if (next === '' || next === ' ') return t;
  }
  return p + ' ' + t;
}

function escapeHtml(text) {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

/* Accepts either the bare name ("LOW") or the full code ("SEV_LOW"). */
function normalizeEnum(raw, prefix, allowed, label) {
  var value = raw.trim().toUpperCase().replace(/[\s-]+/g, '_');
  if (value.indexOf(prefix) !== 0) value = prefix + value;
  if (allowed.indexOf(value) === -1) {
    throw ParseError(
      label + ' "' + raw.trim() + '" is not valid. Allowed: ' +
        allowed.map(function (a) { return a.slice(prefix.length); }).join(', ')
    );
  }
  return value;
}

/*
 * Rebuilds the description markup in the same shape the tool already stores:
 * the System section runs inline after a bold label, every other section gets
 * a bold label on its own paragraph followed by its body paragraphs.
 */
function sectionsToHtml(sections) {
  var out = [];
  sections.forEach(function (section) {
    var label = escapeHtml(section.name);

    if (section.html) {
      // A single paragraph still reads better beside its label, which is how
      // the System line has always looked.
      var single = /^<p>([\s\S]*)<\/p>$/i.exec(section.html);
      if (/^system$/i.test(section.name) && single && single[1].indexOf('<p') === -1) {
        out.push('<p><strong>' + label + '</strong>: ' + single[1] + '</p>');
      } else {
        out.push('<p><strong>' + label + ': </strong></p>');
        out.push(section.html);
      }
      return;
    }

    var paragraphs = section.paragraphs.map(escapeHtml);
    if (/^system$/i.test(section.name)) {
      out.push('<p><strong>' + label + '</strong>: ' + paragraphs.join(' ') + '</p>');
      return;
    }
    out.push('<p><strong>' + label + ': </strong></p>');
    paragraphs.forEach(function (p, i) {
      if (i > 0) out.push('<p><br></p>');
      out.push('<p>' + p + '</p>');
    });
  });
  return out.join('');
}

function parseFinding(text, options) {
  if (typeof text !== 'string' || text.trim() === '') {
    throw ParseError('The finding file is empty.');
  }

  var lines = text.replace(/\r\n?/g, '\n').split('\n');
  var header = {};
  var sections = [];
  var current = null;
  var inHeader = true;

  lines.forEach(function (line, index) {
    var lineNo = index + 1;

    var sectionMatch = /^#\s*(.+?)\s*$/.exec(line);
    if (sectionMatch) {
      inHeader = false;
      current = { name: sectionMatch[1], lines: [] };
      sections.push(current);
      return;
    }

    if (inHeader) {
      if (line.trim() === '' || /^\s*(#|\/\/)/.test(line)) return;
      var kv = /^([A-Za-z_]+)\s*:\s*(.*)$/.exec(line);
      if (!kv) {
        throw ParseError(
          'Line ' + lineNo + ' is neither a "key: value" header nor a "# Section" heading: ' + line.trim()
        );
      }
      var key = kv[1].toLowerCase();
      if (KNOWN_KEYS.indexOf(key) === -1) {
        throw ParseError(
          'Line ' + lineNo + ': unknown key "' + kv[1] + '". Known keys: ' + KNOWN_KEYS.join(', ')
        );
      }
      if (Object.prototype.hasOwnProperty.call(header, key)) {
        throw ParseError('Line ' + lineNo + ': key "' + key + '" appears twice.');
      }
      header[key] = kv[2].trim();
      return;
    }

    current.lines.push(line);
  });

  return buildFinding(header, sections, {
    style: 'text',
    titlePrefix: (options || {}).titlePrefix,
  });
}

/*
 * Validates and normalises one finding, whatever syntax it arrived in.
 *
 * `header` holds raw string values keyed by the names in KNOWN_KEYS, and
 * `sections` is an ordered list of { name, lines } that becomes the
 * description. Both the "# Section" text format and a CSV row land here, so
 * the rules below are the only copy of them.
 */
function buildFinding(header, sections, context) {
  var ctx = context || {};
  var where = ctx.where ? ctx.where + ': ' : '';
  var missing = ctx.style === 'csv'
    ? function (key) { return 'Missing required column "' + key + '".'; }
    : function (key) { return 'Missing required header "' + key + ':".'; };

  if (!header.title) throw ParseError(where + missing('title'));
  var rawTitle = header.title;
  var prefixedTitle = applyTitlePrefix(rawTitle, ctx.titlePrefix);
  if (!header.severity) throw ParseError(where + missing('severity'));
  if (sections.length === 0) {
    throw ParseError(
      where + (ctx.style === 'csv'
        ? 'No description columns had any text, so the description would be empty.'
        : 'The file has no "# Section" blocks, so the description would be empty.')
    );
  }

  // Blank lines separate paragraphs; wrapped lines inside a paragraph reflow.
  sections.forEach(function (section) {
    if (section.html) return;
    var paragraphs = [];
    var buffer = [];
    section.lines.forEach(function (line) {
      if (line.trim() === '') {
        if (buffer.length) paragraphs.push(buffer.join(' ').trim());
        buffer = [];
        return;
      }
      buffer.push(line.trim());
    });
    if (buffer.length) paragraphs.push(buffer.join(' ').trim());
    section.paragraphs = paragraphs.filter(function (p) { return p !== ''; });
  });

  var empty = sections.filter(function (s) { return !s.html && s.paragraphs.length === 0; });
  if (empty.length) {
    throw ParseError(
      where + 'Section(s) with no text: ' +
        empty.map(function (s) { return '"' + s.name + '"'; }).join(', ')
    );
  }

  if (header.due && !/^\d{2}\.\d{2}\.\d{4}$/.test(header.due)) {
    throw ParseError(where + 'due "' + header.due + '" must be formatted dd.MM.yyyy, e.g. 31.10.2027.');
  }

  var assetSearches = splitSearches(header.assetsearch);

  var assets = [];
  if (header.assets) {
    assets = header.assets.split(/[\s,;]+/).filter(Boolean);
    var bad = assets.filter(function (a) { return !/^\d+$/.test(a); });
    if (bad.length) {
      throw ParseError(
        where + 'assets must be numeric row keys (e.g. 10001), got: ' + bad.join(', ') +
          '. Note this is the internal row key, not the bracketed reference number.'
      );
    }
  }

  return {
    title: prefixedTitle,
    rawTitle: rawTitle,
    severity: normalizeEnum(header.severity, 'SEV_', SEVERITIES, where + 'severity'),
    handling: header.handling
      ? normalizeEnum(header.handling, 'IHA_', HANDLINGS, where + 'handling')
      : 'IHA_NOT_YET_DETERMINED',
    due: header.due || null,
    owner: header.owner || null,
    ou: header.ou || null,
    category: header.category
      ? normalizeEnum(header.category, 'RSO_', CATEGORIES, where + 'category')
      : DEFAULT_CATEGORY,
    assets: assets,
    assetSearch: header.assetsearch || null,
    assetSearches: assetSearches,
    sections: sections.map(function (s) {
      return { name: s.name, paragraphs: s.paragraphs, html: s.html || null };
    }),
    descriptionHtml: sectionsToHtml(sections),
  };
}

/* ------------------------------------------------------------------ bundles */

/*
 * A bundle holds several findings in one file, separated by a line of three or
 * more dashes. A leading block that declares no title and opens no section is
 * taken as defaults for every finding after it, which is how one owner and one
 * set of assets get shared across a batch.
 *
 * A file with no separator and a title parses exactly as it always did, so
 * single-finding files keep working untouched.
 */

function splitBlocks(text) {
  return text.replace(/\r\n?/g, '\n').split(/\n[ \t]*-{3,}[ \t]*(?=\n|$)/);
}

/*
 * A finding must open at least one section, so a leading block without one is
 * the defaults block. Testing for the section rather than for the absence of a
 * title means a stray "title:" in the defaults lands on its own clear error
 * instead of being reported as a finding missing its severity.
 */
function hasSection(block) {
  return /^[ \t]*#[ \t]*\S/m.test(block);
}

/* Reads a header-only block, validating keys but leaving values raw. */
function parseDefaults(block) {
  var out = {};
  block.split('\n').forEach(function (line, index) {
    if (line.trim() === '' || /^\s*\/\//.test(line)) return;
    var kv = /^([A-Za-z_]+)\s*:\s*(.*)$/.exec(line);
    if (!kv) {
      throw ParseError('Defaults block, line ' + (index + 1) + ' is not "key: value": ' + line.trim());
    }
    var key = kv[1].toLowerCase();
    if (KNOWN_KEYS.indexOf(key) === -1) {
      throw ParseError('Defaults block: unknown key "' + kv[1] + '". Known keys: ' + KNOWN_KEYS.join(', '));
    }
    if (PER_FINDING_KEYS.indexOf(key) !== -1) {
      throw ParseError(
        '"' + key + '" cannot be a default — it belongs to a single finding. ' +
          'Inheriting it silently would file findings against the wrong ' +
          (key === 'assets' ? 'systems' : key === 'title' ? 'record' : 'person or unit') +
          '. Put "' + key + ':" on each finding that needs it.'
      );
    }
    out[key] = kv[2].trim();
  });
  return out;
}

/* Which header keys a finding block sets for itself. */
function keysDefinedIn(block) {
  var defined = {};
  var lines = block.replace(/\r\n?/g, '\n').split('\n');
  for (var i = 0; i < lines.length; i++) {
    if (/^[ \t]*#[ \t]*\S/.test(lines[i])) break; // header ends at the first section
    var kv = /^([A-Za-z_]+)\s*:/.exec(lines[i]);
    if (kv) defined[kv[1].toLowerCase()] = true;
  }
  return defined;
}

/* Defaults are applied textually, so there is only one parsing path. */
function withDefaults(block, defaults) {
  var defined = keysDefinedIn(block);
  var extra = [];
  Object.keys(defaults).forEach(function (key) {
    if (!defined[key]) extra.push(key + ': ' + defaults[key]);
  });
  return extra.length ? extra.join('\n') + '\n' + block : block;
}

function parseBundle(text, options) {
  if (typeof text !== 'string' || text.trim() === '') {
    throw ParseError('The file is empty.');
  }

  var raw = splitBlocks(text);
  // Remember that a separator was there even if what followed was blank,
  // otherwise "defaults, separator, nothing" looks like a lone finding.
  var hadSeparator = raw.length > 1;
  var blocks = raw.filter(function (b) { return b.trim() !== ''; });
  if (blocks.length === 0) throw ParseError('The file has no content.');

  var defaults = {};
  var first = 0;
  if (hadSeparator && !hasSection(blocks[0])) {
    defaults = parseDefaults(blocks[0]);
    first = 1;
  }

  if (first >= blocks.length) {
    throw ParseError('The file sets defaults but contains no findings.');
  }

  var findings = [];
  for (var i = first; i < blocks.length; i++) {
    var position = findings.length + 1;
    try {
      findings.push(parseFinding(withDefaults(blocks[i], defaults), options));
    } catch (e) {
      throw ParseError('Finding ' + position + ' of ' + (blocks.length - first) + ': ' + e.message);
    }
  }

  var titles = {};
  findings.forEach(function (f, index) {
    var key = f.title.toLowerCase();
    if (titles[key]) {
      throw ParseError(
        'Findings ' + titles[key] + ' and ' + (index + 1) + ' have the same title: ' + f.title
      );
    }
    titles[key] = index + 1;
  });

  return { defaults: defaults, findings: findings };
}

/* ---------------------------------------------------------------- csv rows */

/*
 * One finding per row.
 *
 * Columns whose name matches a known key supply that field. Every other
 * column becomes a description section, named after the column and kept in
 * column order, so the spreadsheet's own layout decides the description —
 * typically System, Issue, Impact, Measure.
 */
function parseFindingsCsv(text, csvReader, options) {
  var reader = csvReader || (typeof window !== 'undefined' ? window.GrcCsv : null);
  if (!reader) throw ParseError('The CSV reader is not available.');

  var table = reader.parseCsvTable(text);

  var keyColumns = {};
  var sectionColumns = [];
  table.header.forEach(function (name) {
    // "Asset Search", "asset_search" and "assetsearch" are the same column.
    var key = name.toLowerCase().replace(/[\s_-]+/g, '');
    if (KNOWN_KEYS.indexOf(key) !== -1) keyColumns[name] = key;
    else sectionColumns.push(name);
  });

  if (!sectionColumns.length) {
    throw ParseError(
      'No description columns. Add at least one column that is not ' +
        KNOWN_KEYS.join('/') + ' — for example System, Issue, Impact, Measure.'
    );
  }

  var findings = table.records.map(function (entry) {
    var header = {};
    Object.keys(keyColumns).forEach(function (column) {
      var value = (entry.record[column] || '').trim();
      if (value !== '') header[keyColumns[column]] = value;
    });

    var sections = [];
    sectionColumns.forEach(function (column) {
      var cell = entry.record[column];
      if (cell === undefined || cell.trim() === '') return;
      if (looksLikeHtml(cell)) {
        sections.push({ name: column, html: sanitizeHtml(cell), paragraphs: [cell] });
      } else {
        sections.push({ name: column, lines: cell.replace(/\r\n?/g, '\n').split('\n') });
      }
    });

    return buildFinding(header, sections, {
      style: 'csv',
      titlePrefix: (options || {}).titlePrefix,
      where: 'Row ' + entry.rowNumber + ' ("' + (entry.record[findTitleColumn(keyColumns)] || '').slice(0, 40) + '")',
    });
  });

  var titles = {};
  findings.forEach(function (f, index) {
    var key = f.title.toLowerCase();
    if (titles[key]) {
      throw ParseError(
        'Rows ' + titles[key] + ' and ' + (index + 1) + ' have the same title: ' + f.title
      );
    }
    titles[key] = index + 1;
  });

  return { defaults: {}, findings: findings, delimiter: table.delimiter, sectionColumns: sectionColumns };
}

function findTitleColumn(keyColumns) {
  var found = '';
  Object.keys(keyColumns).forEach(function (column) {
    if (keyColumns[column] === 'title') found = column;
  });
  return found;
}

/* Picks the reader by shape so either format can be dropped on the tool. */
function looksLikeCsv(text, filename) {
  if (filename && /\.(csv|tsv)$/i.test(filename)) return true;
  if (filename && /\.(txt|md)$/i.test(filename)) return false;
  var firstLine = text.replace(/^﻿/, '').split(/\r?\n/)[0] || '';
  return /(^|[,;\t])\s*title\s*($|[,;\t])/i.test(firstLine);
}

function parseAny(text, filename, csvReader, options) {
  return looksLikeCsv(text, filename)
    ? parseFindingsCsv(text, csvReader, options)
    : parseBundle(text, options);
}

var api = {
  parseFinding: parseFinding,
  parseBundle: parseBundle,
  parseFindingsCsv: parseFindingsCsv,
  parseAny: parseAny,
  looksLikeCsv: looksLikeCsv,
  sectionsToHtml: sectionsToHtml,
  escapeHtml: escapeHtml,
  applyTitlePrefix: applyTitlePrefix,
  splitSearches: splitSearches,
  sanitizeHtml: sanitizeHtml,
  looksLikeHtml: looksLikeHtml,
  SEVERITIES: SEVERITIES,
  HANDLINGS: HANDLINGS,
  CATEGORIES: CATEGORIES,
  CATEGORY_LABELS: CATEGORY_LABELS,
  DEFAULT_CATEGORY: DEFAULT_CATEGORY,
};

if (typeof module !== 'undefined' && module.exports) module.exports = api;
if (typeof window !== 'undefined') window.GrcFindingParser = api;

})();

/* ---- src/grc-draft.js ---- */
/*
 * GRC-Tool draft importer.
 *
 * Runs inside an open "ISMS Security Issue" edit page, reads a finding from a
 * text file and saves it as a DRAFT via the page's own "Speichern" action.
 *
 * It deliberately never touches launchIssueButton ("... aktivieren"),
 * saveAndBackActionButton or actionCancelOrBackButton (both non-ajax, they
 * destroy the CDI conversation), or actionDeleteButton.
 *
 * Expects window.GrcFindingParser (see src/parse-finding.js).
 */

(function () {
  'use strict';

  /* ---------------------------------------------------------------- constants */

  // Frozen. Never assembled from fragments: actionDeleteButton differs from the
  // save button only in the trailing segment and has no confirmation dialog.
  var SAVE_SUFFIX = '-beforeSubmitSubView-interimSaveActionButton';
  var FORBIDDEN = ['Delete', 'launch', 'Cancel', 'saveAndBack'];

  var SUFFIX = {
    title: 'reportPartFields-name-vComp',
    severity: 'reportPartFields-issSeverityField-vComp_input',
    handling: 'reportPartFields-issHandlingField-vComp_input',
    description: 'reportPartFields-descriptionField-vComp_input',
    due: 'dueDateField-vComp_input',
    // the form labels this one "Identifikationsquelle"
    category: 'fieldsRepeatcustField-ISSUE-BUSCAT-BUSCAT-0-fieldInstance-fieldInstanceSingle-vComp_input',
  };

  var ALLOCATION_INPUT = '-autocomplete_input';
  var ALLOCATION_HINPUT = '-autocomplete_hinput';

  /* ------------------------------------------------------------------ helpers */

  function form() {
    var f = document.getElementById('contentForm');
    if (!f) throw new Error('No #contentForm on this page. Open an issue edit page first.');
    return f;
  }

  /* Encodes exactly the way the application's own requests do. */
  function enc(value) {
    return encodeURIComponent(value == null ? '' : String(value)).replace(/%20/g, '+');
  }

  function body(pairs) {
    return pairs
      .map(function (p) { return enc(p[0]) + '=' + enc(p[1]); })
      .join('&');
  }

  /*
   * Resolves a generated component name by its stable suffix.
   *
   * Requires a name attribute, which excludes the read-only decorations that
   * share the same id substring (e.g. three elements end in
   * "reportPartFields-name-vComp", only one is submittable).
   */
  function namedBySuffix(suffix, opts) {
    var options = opts || {};
    var hits = [];
    var all = form().querySelectorAll('[name]');
    for (var i = 0; i < all.length; i++) {
      var name = all[i].getAttribute('name');
      if (name && name.length >= suffix.length && name.slice(-suffix.length) === suffix) {
        hits.push(all[i]);
      }
    }
    if (hits.length === 0) {
      if (options.optional) return null;
      throw new Error('Could not find a form field ending in "' + suffix + '". The application may have been updated.');
    }
    if (hits.length > 1 && !options.many) {
      throw new Error(
        'Found ' + hits.length + ' fields ending in "' + suffix + '"; expected one. Refusing to guess.'
      );
    }
    return options.many ? hits : hits[0];
  }

  function saveButtonName() {
    var btn = namedBySuffix(SAVE_SUFFIX, { optional: true });
    var name = btn ? btn.getAttribute('name') : null;
    if (!name) {
      var byId = document.querySelector('[id$="' + SAVE_SUFFIX + '"]');
      name = byId ? byId.id : null;
    }
    if (!name) throw new Error('Could not find the "Speichern" (interim save) button on this page.');
    FORBIDDEN.forEach(function (word) {
      if (name.toLowerCase().indexOf(word.toLowerCase()) !== -1) {
        throw new Error('Refusing to use "' + name + '" as the save action.');
      }
    });
    return name;
  }

  function viewState() {
    var el = form().querySelector('input[name="jakarta.faces.ViewState"]');
    if (!el || !el.value) throw new Error('No jakarta.faces.ViewState in the form. Reload the page.');
    return el.value;
  }

  /*
   * Every request target passes through here.
   *
   * The URLs are built from the page's own form actions, which are relative in
   * practice — but an absolute one would resolve to whatever host it named,
   * and the finding text and view state would go there. Rather than trust the
   * markup, the origin is checked: this script talks to the page it is running
   * on and nowhere else.
   */
  function sameOrigin(url) {
    var resolved = new URL(url, location.href);
    // Host and protocol rather than origin: opaque origins compare equal to
    // each other, which would wave through a host on a page that has none.
    if (resolved.host !== location.host || resolved.protocol !== location.protocol) {
      throw new Error(
        'Refusing to send anything to ' + (resolved.protocol + '//' + resolved.host) +
          '; this page is ' + (location.protocol + '//' + location.host) + '.'
      );
    }
    return resolved.href;
  }

  /* The CDI conversation id must be carried forward, never hardcoded. */
  function postUrl() {
    var action = form().getAttribute('action');
    if (!action) throw new Error('#contentForm has no action attribute.');
    return sameOrigin(action);
  }

  /*
   * Serializes the live form, so page-state fields we do not model
   * (actionType, DataTable state echoes, tabView_activeIndex, ViewState,
   * the system-managed "Ausgangslage") travel along untouched.
   */
  function serializeForm() {
    var pairs = [];
    var els = form().elements;
    for (var i = 0; i < els.length; i++) {
      var el = els[i];
      var name = el.getAttribute && el.getAttribute('name');
      if (!name || el.disabled) continue;
      var type = (el.type || '').toLowerCase();
      if (type === 'submit' || type === 'button' || type === 'reset' || type === 'image') continue;
      if (type === 'file') continue;
      if ((type === 'checkbox' || type === 'radio') && !el.checked) continue;
      if (isRelocatedAtRuntime(el)) continue;
      if (el.value === '' && el.getAttribute && el.getAttribute('data-p-required') === 'true') continue;
      if (el.tagName === 'SELECT') {
        if (el.multiple) {
          for (var j = 0; j < el.options.length; j++) {
            if (el.options[j].selected) pairs.push([name, el.options[j].value]);
          }
        } else {
          pairs.push([name, el.value]);
        }
        continue;
      }
      pairs.push([name, el.value]);
    }
    return pairs;
  }

  function override(pairs, name, value) {
    var replaced = false;
    var out = pairs.map(function (p) {
      if (p[0] !== name) return p;
      replaced = true;
      return [name, value];
    });
    if (!replaced) out.push([name, value]);
    return out;
  }

  /*
   * Every request the importer makes, counted, so a slow run can be read
   * rather than guessed at. A body-level cache would not help: each issue is
   * its own JSF conversation, so every payload carries that conversation's
   * ViewState and no two bodies are ever identical. What repeats is the
   * question being asked, which is what the caches below key on.
   */
  var traffic = { sent: 0, saved: 0 };

  function post(url, payload, extraHeaders) {
    traffic.sent++;
    var headers = {
      'content-type': 'application/x-www-form-urlencoded; charset=UTF-8',
      'faces-request': 'partial/ajax',
      'x-requested-with': 'XMLHttpRequest',
    };
    // An empty value removes a header: the non-ajax navigation posts must not
    // carry faces-request, or Mojarra runs the partial lifecycle on them.
    Object.keys(extraHeaders || {}).forEach(function (k) {
      if (extraHeaders[k] === '') delete headers[k];
      else headers[k] = extraHeaders[k];
    });
    return fetch(sameOrigin(url), {
      method: 'POST',
      headers: headers,
      body: payload,
      credentials: 'same-origin',
    }).then(function (res) {
      return res.text().then(function (text) {
        return { status: res.status, text: text };
      });
    });
  }

  /* ------------------------------------------------------- response inspection */

  function inspect(res) {
    var problems = [];
    var notes = [];

    if (res.status !== 200) problems.push('HTTP ' + res.status);

    /*
     * Every full page embeds a PrimeFaces map of exception class to error
     * page — errorPages:{'…NonexistentConversationException':'/error/expired.xhtml',
     * '…AuthenticationException':'/error/notAuthenticated.xhtml', …} — so the
     * names of those pages appear in perfectly healthy responses. Scanning for
     * them raw reports every page as expired AND unauthenticated at once.
     */
    var scan = res.text.replace(/errorPages\s*:\s*\{[^}]*\}/g, 'errorPages:{}');

    var redirect = /<redirect url="([^"]+)"/.exec(scan);
    if (redirect) {
      if (/\/error\//.test(redirect[1])) problems.push('Server redirected to ' + redirect[1]);
      else notes.push('Server redirected to ' + redirect[1]);
    }

    if (/ViewExpiredException|NonexistentConversationException|\/error\/expired\.xhtml/.test(scan)) {
      problems.push('The session view or conversation expired. Reload the page and try again.');
    }
    if (/\/error\/notAuthenticated\.xhtml/.test(scan)) {
      problems.push('Not authenticated — log in again.');
    }
    var err = /<error-name>([^<]+)<\/error-name>/.exec(scan);
    if (err) problems.push('Server error: ' + err[1]);

    if (/validationFailed["']?\s*:\s*true/.test(scan)) {
      problems.push('The server reported a validation failure.');
    }

    // Growl messages: msgs:[] on a clean save.
    var msgs = [];
    var re = /msgs:\s*(\[[\s\S]*?\])\s*\}\s*\)/g;
    var m;
    while ((m = re.exec(scan)) !== null) {
      if (m[1].replace(/\s/g, '') === '[]') continue;
      msgs.push(m[1].slice(0, 600));
    }
    if (msgs.length) notes.push('Messages from the application: ' + msgs.join(' | '));

    // Field-level JSF messages.
    var fieldMsgs = scan.match(/class="ui-message-error-detail"[^>]*>([^<]{1,200})/g) || [];
    fieldMsgs.slice(0, 8).forEach(function (f) {
      problems.push('Field error: ' + f.replace(/^[\s\S]*?>/, ''));
    });

    return { ok: problems.length === 0, problems: problems, notes: notes };
  }

  /* --------------------------------------------------------------- contexts */

  /*
   * Lookups and the asset dialog have to work both on the page you are looking
   * at and on a page the bulk path only fetched, so both are addressed through
   * a context: the document to read ids from, where to post, and which
   * ViewState to carry.
   */
  function liveCtx() {
    return { doc: document, url: postUrl(), viewState: viewState() };
  }

  function namesEndingWith(ctx, suffix) {
    var out = [];
    var root = ctx.doc.getElementById('contentForm');
    if (!root) throw new Error('No #contentForm in this document.');
    var all = root.querySelectorAll('[name]');
    for (var i = 0; i < all.length; i++) {
      var n = all[i].getAttribute('name');
      if (n && n.length >= suffix.length && n.slice(-suffix.length) === suffix) out.push(n);
    }
    return out;
  }

  /* Owner first, org unit second, in document order. */
  function allocationIds(ctx) {
    var inputs = namesEndingWith(ctx, ALLOCATION_INPUT);
    var hidden = namesEndingWith(ctx, ALLOCATION_HINPUT);
    if (inputs.length !== 2 || hidden.length !== 2) {
      throw new Error(
        'Expected exactly 2 allocation autocompletes (owner + org unit), found ' +
          inputs.length + ' visible / ' + hidden.length + ' hidden. Refusing to guess which is which.'
      );
    }
    return {
      owner: { id: inputs[0].replace(/_input$/, ''), input: inputs[0], hidden: hidden[0] },
      orgUnit: { id: inputs[1].replace(/_input$/, ''), input: inputs[1], hidden: hidden[1] },
    };
  }

  /* --------------------------------------------------------------- lookups */

  /*
   * Resolves a display name to the numeric id its hidden companion carries, by
   * firing the field's own completion request. Both allocation fields are the
   * same PrimeFaces component, so one function serves owner and org unit.
   */
  var lookupCache = {};

  /*
   * The completion search matches a substring of the person's name, so typing
   * "mor" returns Beat Amrein as well as Moritz Muster. The comma and the
   * unit in a suggestion's label ("Moritz Muster, AA-BB-CC") are display only,
   * so a query carrying them can come back empty.
   *
   * Probes therefore go from the exact text to progressively shorter prefixes,
   * and whatever a probe returns is matched against the full text that was
   * asked for. That accepts both "Moritz Muster" and "Moritz Muster, AA-BB-CC".
   */
  function probesFor(name) {
    var probes = [];
    function add(p) {
      p = (p || '').trim();
      if (p && probes.indexOf(p) === -1) probes.push(p);
    }
    var full = name.trim();
    add(full);
    add(full.split(',')[0]);
    add(full.split(',')[0].split(/\s+/)[0]);
    return probes;
  }

  /* Decides which suggestion the written name meant, or none of them. */
  function pickCandidate(items, name) {
    var needle = name.trim().toLowerCase();

    var exact = items.filter(function (i) { return i.label.toLowerCase() === needle; });
    if (exact.length === 1) return exact[0];

    var prefix = items.filter(function (i) { return i.label.toLowerCase().indexOf(needle) === 0; });
    if (prefix.length === 1) return prefix[0];

    // "Moritz Muster, AA-BB-CC" written out in full, against the same label.
    var loose = items.filter(function (i) {
      return i.label.toLowerCase().replace(/\s+/g, ' ') === needle.replace(/\s+/g, ' ');
    });
    if (loose.length === 1) return loose[0];

    if (items.length === 1) return items[0];
    return null;
  }

  function resolveAutocomplete(ctx, acId, name, what) {
    var cacheKey = what + '\u0000' + name.trim().toLowerCase();
    if (lookupCache[cacheKey]) {
      traffic.saved++;
      return Promise.resolve(lookupCache[cacheKey]);
    }

    var probes = probesFor(name);

    function attempt(index, seen) {
      if (index >= probes.length) {
        if (seen.length) {
          throw new Error(
            '"' + name + '" did not match one ' + what + ' (' + seen.length +
              ' near matches). Write it exactly as the tool shows it:\n  ' +
              seen.slice(0, 15).map(function (i) { return i.label; }).join('\n  ')
          );
        }
        throw new Error(
          'No ' + what + ' matched "' + name + '". The search looks for part of the name, ' +
            'so try the name alone, without the unit.'
        );
      }
      return queryOnce(ctx, acId, probes[index], what).then(function (items) {
        var hit = pickCandidate(items, name);
        if (hit) return hit;
        return attempt(index + 1, seen.length >= items.length ? seen : items);
      });
    }

    return attempt(0, []).then(function (chosen) {
      lookupCache[cacheKey] = chosen;
      return chosen;
    });
  }

  /*
   * One autocomplete answer per question asked, rather than per finding that
   * asks it. Two owners sharing a first name probe the same short term, and
   * the ladder in probesFor means a column of names asks the same shorter
   * questions over and over.
   *
   * The suggestions for a term depend on the field and the term, never on
   * which issue is open, so they survive the whole run.
   */
  var probeCache = {};

  function queryOnce(ctx, acId, query, what) {
    var probeKey = what + '\u0000' + query.trim().toLowerCase();
    if (Object.prototype.hasOwnProperty.call(probeCache, probeKey)) {
      traffic.saved++;
      return Promise.resolve(probeCache[probeKey]);
    }

    var payload = body([
      ['jakarta.faces.partial.ajax', 'true'],
      ['jakarta.faces.source', acId],
      ['jakarta.faces.partial.execute', acId],
      ['jakarta.faces.partial.render', acId],
      [acId, acId],
      [acId + '_query', query],
      [acId + '_input', query],
      [acId + '_hinput', query],
      ['jakarta.faces.ViewState', ctx.viewState],
    ]);

    return post(ctx.url, payload).then(function (res) {
      var check = inspect(res);
      if (!check.ok) throw new Error(what + ' lookup failed: ' + check.problems.join('; '));
      var items = parseSuggestions(res.text);
      probeCache[probeKey] = items;
      return items;
    });
  }

  function parseSuggestions(text) {
    var items = [];
    var re = /data-item-value="([^"]+)"\s+data-item-label="([^"]*)"/g;
    var m;
    while ((m = re.exec(text)) !== null) {
      items.push({ id: m[1], label: m[2] });
    }
    return items;
  }

  /* Fills in whichever of owner / org unit the finding names. */
  function resolveAllocation(ctx, finding) {
    var ids = allocationIds(ctx);
    var chain = Promise.resolve();

    if (finding.owner && !finding.resolvedOwner) {
      chain = chain.then(function () {
        return resolveAutocomplete(ctx, ids.owner.id, finding.owner, 'person').then(function (p) {
          finding.resolvedOwner = p;
        });
      });
    }
    if (finding.ou && !finding.resolvedOu) {
      chain = chain.then(function () {
        return resolveAutocomplete(ctx, ids.orgUnit.id, finding.ou, 'organisational unit').then(function (p) {
          finding.resolvedOu = p;
        });
      });
    }
    return chain;
  }

  /* ----------------------------------------------------------- asset linking */

  /*
   * The asset picker is a lazily built dialog: a fresh edit page carries only
   * the link that opens it and the empty dialog shell. Its add button, scope
   * radio and table do not exist until the content has been loaded, and the
   * table holds no rows until it has been queried once. So the whole sequence
   * the application itself performs has to be replayed:
   *
   *   open the dialog -> load its content -> widen the scope -> populate the
   *   table -> select the rows and add them
   */
  /*
   * The add response re-renders the linked-asset list, not the picker, so a
   * row key does not come back as a data-rk there. Each linked asset is
   * rendered as a link to itself, which is the dependable marker:
   *
   *   <a href="/asset/edit.xhtml?identifier=10001" ...>
   *
   * The separator and the digit guard stop 1000 from matching 10001.
   */
  function isLinkedInResponse(text, id) {
    if (new RegExp('[?&]identifier=' + id + '(?![0-9])').test(text)) return true;
    return text.indexOf('data-rk="' + id + '"') !== -1;
  }

  /* How many search hits may be added without naming them individually. */
  var MAX_SEARCH_MATCHES = 5;

  /*
   * Marks an error as the finding's own: a search that matches nothing or too
   * much. Retrying it against a freshly opened picker would ask the same
   * question and get the same answer, so it is reported rather than retried.
   */
  function findingFault(message) {
    var e = new Error(message);
    e.findingFault = true;
    return e;
  }

  /*
   * Reads the picker's result rows: the row key the selection needs, plus the
   * reference text and status so what gets attached can be shown rather than
   * just counted. Scripts are stripped first, since each cell carries an
   * inline tooltip widget that would otherwise land in the text.
   */
  function parseAssetRows(text) {
    var rows = [];
    var cleaned = text.replace(/<script[\s\S]*?<\/script>/gi, ' ');
    var rowRe = /<tr[^>]*data-rk="(\d+)"[^>]*>([\s\S]*?)<\/tr>/g;
    var m;
    while ((m = rowRe.exec(cleaned)) !== null) {
      var cells = [];
      var cellRe = /<td[^>]*>([\s\S]*?)<\/td>/g;
      var c;
      while ((c = cellRe.exec(m[2])) !== null) {
        var txt = c[1].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
        // each status cell repeats its word for the tooltip; collapse it
        txt = txt.replace(/^(.+?)\s*\1$/, '$1');
        cells.push(txt);
      }
      var labelled = cells.filter(function (x) { return x !== ''; });
      rows.push({
        id: m[1],
        label: labelled.length ? labelled[0] : '(unnamed)',
        status: labelled.length ? labelled[labelled.length - 1] : '',
      });
    }
    return rows;
  }

  /*
   * Decides which rows to attach.
   *
   * Explicit ids always win; a search term then only brings them into range.
   * With no ids, a search that lands on a handful of assets attaches all of
   * them, which is the common case — one finding affecting several hosts. A
   * broader hit is refused rather than guessed at.
   */
  function chooseAssetRows(rows, assetIds, searchTerm) {
    if (assetIds.length) {
      var byId = {};
      rows.forEach(function (r) { byId[r.id] = r; });
      return {
        ids: assetIds,
        rows: assetIds.map(function (id) { return byId[id] || { id: id, label: '(not listed)', status: '' }; }),
      };
    }

    if (!searchTerm) return { ids: [], rows: [] };

    if (rows.length === 0) {
      throw findingFault('The asset search "' + searchTerm + '" matched nothing.');
    }
    if (rows.length > MAX_SEARCH_MATCHES) {
      throw findingFault(
        'The asset search "' + searchTerm + '" matched ' + rows.length + ' assets, more than the ' +
          MAX_SEARCH_MATCHES + ' that are attached automatically. Narrow the search, or list the ' +
          'row keys in the assets column. First few:\n  ' +
          rows.slice(0, 8).map(function (r) { return r.id + '  ' + r.label; }).join('\n  ')
      );
    }
    return { ids: rows.map(function (r) { return r.id; }), rows: rows };
  }

  /*
   * Which assets the picker offers at all depends on a scope radio inside the
   * dialog. Its default is narrow — in the capture it listed nothing — and one
   * of its options is the user's own assets, which is not what an import
   * wants: a finding regularly names a host somebody else owns.
   *
   * The option values are not guessed. The dialog's own markup is read after
   * it loads and the widest option is taken, so an interface in either
   * language, or a renamed option after an upgrade, still resolves. Anything
   * that names "own" is excluded outright.
   */
  var SCOPE_OWN = /(^|[^a-z])(own|eigen\w*|meine|mein|my|mine|responsib\w*|verantwort\w*|zugeteilt|assigned)([^a-z]|$)/i;
  var SCOPE_WIDE = /(^|[^a-z])(all|alle|s(ae|ä)mtlich\w*|free|frei\w*|global|gesamt\w*|search|suche|any)([^a-z]|$)/i;
  /* The value the capture used; kept as the fallback when nothing is readable. */
  var SCOPE_FALLBACK = 'FREE_SEARCH';

  /*
   * Reads the scope radio out of the loaded dialog. PrimeFaces renders each
   * item as an <input type="radio"> carrying the radio's name, with its text
   * in a <label for="..."> next to it.
   */
  function parseScopeOptions(text, radioName) {
    var options = [];
    var seen = {};
    var inputRe = /<input\b[^>]*>/gi;
    var tag;
    while ((tag = inputRe.exec(text)) !== null) {
      var html = tag[0];
      if (!/type\s*=\s*["']?radio/i.test(html)) continue;
      var name = (html.match(/\bname\s*=\s*"([^"]*)"/i) || [])[1];
      if (!name || name !== radioName) continue;
      var value = (html.match(/\bvalue\s*=\s*"([^"]*)"/i) || [])[1];
      if (value == null || value === '' || seen[value]) continue;
      seen[value] = true;
      var id = (html.match(/\bid\s*=\s*"([^"]*)"/i) || [])[1] || '';
      var label = '';
      if (id) {
        var labelRe = new RegExp('<label[^>]*\\bfor\\s*=\\s*"' + id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '"[^>]*>([\\s\\S]*?)<\\/label>', 'i');
        var hit = text.match(labelRe);
        if (hit) label = hit[1].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
      }
      options.push({
        value: value,
        label: label,
        checked: /\bchecked\b/i.test(html),
      });
    }
    return options;
  }

  /*
   * Picks the scope that searches the most. An option naming "own" is never
   * taken, even if it is the only one left — the fallback value is better than
   * knowingly searching a subset.
   */
  function chooseScope(options) {
    function names(o) { return o.value + ' ' + o.label; }
    var usable = options.filter(function (o) { return !SCOPE_OWN.test(names(o)); });
    var wide = usable.filter(function (o) { return SCOPE_WIDE.test(names(o)); });

    var picked = null;
    // the value the capture proved, when the dialog still offers it
    for (var i = 0; i < wide.length; i++) {
      if (wide[i].value === SCOPE_FALLBACK) picked = wide[i];
    }
    if (!picked && wide.length) picked = wide[0];
    if (!picked && usable.length) picked = usable[0];

    if (picked) {
      return {
        value: picked.value,
        label: picked.label,
        options: options,
        guessed: false,
      };
    }
    return {
      value: SCOPE_FALLBACK,
      label: '',
      options: options,
      guessed: true,
    };
  }

  function scopeNote(scope) {
    var shown = scope.value + (scope.label ? ' (' + scope.label + ')' : '');
    if (scope.guessed) {
      if (!scope.options.length) {
        return 'asset scope ' + shown + ' — the dialog listed no scope options, so the ' +
          'value from the capture was used';
      }
      return 'asset scope ' + shown + ' — every option the dialog offers names "own" (' +
        scope.options.map(function (o) { return o.value; }).join(', ') +
        '), so the value from the capture was used instead';
    }
    var others = scope.options
      .filter(function (o) { return o.value !== scope.value; })
      .map(function (o) { return o.value; });
    return 'asset scope ' + shown + (others.length ? '   not: ' + others.join(', ') : '');
  }

  /*
   * What a dialog response says about the picker.
   *
   * A lazily built dialog renders its content when asked for it, but a second
   * search re-opens one that is already built, and a renderer that answers
   * that with nothing has still left the dialog usable. So the add button is
   * only required the first time; afterwards the scope from the first open is
   * kept.
   */
  function pickerStateFrom(text, radioName, knownScope) {
    if (text.indexOf('-addItemsButton') === -1) {
      return { built: false, scope: knownScope || null };
    }
    var scope = chooseScope(parseScopeOptions(text, radioName));
    // nothing readable this time round; the first open already decided
    if (knownScope && scope.guessed && !scope.options.length) {
      return { built: true, scope: knownScope };
    }
    return { built: true, scope: scope };
  }

  /*
   * Finds the picker on the page and brings it to the state where a search can
   * be typed: dialog open, content loaded, scope widened. Resolves with what
   * the later steps need.
   */
  function openAssetPicker(ctx, known) {
    var root = ctx.doc.getElementById('contentForm') || ctx.doc;
    var link = root.querySelector('[id$="-vComp-linkLink"]');
    var shell = root.querySelector('[id$="-assetSelectionDialog"]');
    if (!link || !shell) {
      throw new Error(
        'This page has no asset picker (looked for a "-vComp-linkLink" and an ' +
          '"-assetSelectionDialog"). Leave the assets column empty, or link them by hand.'
      );
    }

    var dialogPrefix = shell.id.replace(/-assetSelectionDialog$/, '');
    var picker = {
      dialogPrefix: dialogPrefix,
      table: dialogPrefix + '-table',
      radio: dialogPrefix + '-selectionScopeRadio',
      scope: null,
    };

    function step(pairs) {
      return post(ctx.url, body(pairs.concat([['jakarta.faces.ViewState', ctx.viewState]])));
    }
    picker.step = step;

    // 1. open the dialog
    return step([
      ['jakarta.faces.partial.ajax', 'true'],
      ['jakarta.faces.source', link.id],
      ['jakarta.faces.partial.execute', link.id],
      ['jakarta.faces.partial.render', '@none'],
      [link.id, link.id],
    ])
      .then(function () {
        // 2. load its content, which is what creates the add button
        return step([
          ['jakarta.faces.partial.ajax', 'true'],
          ['jakarta.faces.source', shell.id],
          ['primefaces.ignoreautoupdate', 'true'],
          ['jakarta.faces.partial.execute', shell.id],
          ['jakarta.faces.partial.render', shell.id],
          [shell.id, shell.id],
          [shell.id + '_contentLoad', 'true'],
        ]);
      })
      .then(function (res) {
        var check = inspect(res);
        if (!check.ok) throw new Error('Opening the asset picker failed: ' + check.problems.join('; '));

        var state = pickerStateFrom(res.text, picker.radio, known && known.scope);
        if (!state.built) {
          if (!state.scope) {
            throw new Error('The asset picker loaded but has no "add" button. ' + describe(res));
          }
          picker.scope = state.scope;
          return null;
        }

        // 3. widen the scope, reading the options the dialog just rendered
        picker.scope = state.scope;
        return step([
          ['jakarta.faces.partial.ajax', 'true'],
          ['jakarta.faces.source', picker.radio],
          ['jakarta.faces.partial.execute', picker.radio],
          ['jakarta.faces.partial.render', dialogPrefix + '-dialogContent'],
          ['jakarta.faces.behavior.event', 'valueChange'],
          ['jakarta.faces.partial.event', 'change'],
          [picker.radio, picker.scope.value],
        ]);
      })
      .then(function () { return picker; });
  }

  /*
   * One search through the open picker: filter the table, decide what the hits
   * mean, select and add. `skip` holds ids an earlier search already linked.
   */
  /*
   * What each search matched, for the length of the run.
   *
   * Of the five requests a search costs, four are writes against this issue's
   * own dialog and only the fourth is a question: which rows match this text.
   * That answer is about the asset inventory, not about the issue, so a second
   * finding searching the same text already knows it.
   *
   * Whether the answer alone is enough is the part the capture does not
   * settle: the selection in the fifth request has to resolve against the
   * table's model, and skipping the fourth may leave it resolving against
   * nothing. So the skip is taken and then checked -- the add response already
   * says which ids came back linked -- and a shortfall is redone the long way.
   */
  var assetSearchCache = {};

  /*
   * Turned off for the rest of the run the first time a skipped question
   * leaves the selection unresolved, because clearing the cache alone would
   * let the next search refill it and make the same mistake again.
   */
  var shortcutWorks = true;

  function searchKey(term) {
    return String(term == null ? '' : term).replace(/\s+/g, ' ').trim().toLowerCase();
  }

  function linkOnePass(picker, assetIds, searchTerm, skip, options) {
    var opts = options || {};
    var table = picker.table;
    var step = picker.step;
    var pass = {
      term: searchTerm || null,
      visibleRows: 0,
      selectedIds: [],
      selectedRows: [],
      missingFromTable: [],
      linkedCount: 0,
      problems: [],
      ok: true,
      askedAgain: !opts.knownRows,
      /* which of the selected ids the add response showed as linked */
      linkedLookup: {},
    };

    // 4. query the table so its model holds rows the keys can resolve against
    var asked = opts.knownRows
      ? Promise.resolve(null)
      : step([
      ['jakarta.faces.partial.ajax', 'true'],
      ['jakarta.faces.source', table],
      ['jakarta.faces.partial.execute', table],
      ['jakarta.faces.partial.render', table],
      [table, table],
      [table + '_filtering', 'true'],
      [table + '_encodeFeature', 'true'],
      [table + '-refIdColumn-filter', searchTerm || ''],
      [table + '-ownerColumn-filter', ''],
      [table + '-ouColumn-filter', ''],
      [table + '-statusColumn-filter', ''],
      [table + '_selection', ''],
    ]);

    return asked
      .then(function (res) {
        var rows = res ? parseAssetRows(res.text) : opts.knownRows;
        if (res && searchTerm) assetSearchCache[searchKey(searchTerm)] = rows;
        pass.visibleRows = rows.length;

        var choice = chooseAssetRows(rows, assetIds, searchTerm);
        var fresh = choice.ids.filter(function (id) { return skip.indexOf(id) === -1; });
        pass.alreadyLinked = choice.ids.length - fresh.length;
        pass.selectedIds = fresh;
        pass.selectedRows = choice.rows.filter(function (row) { return fresh.indexOf(row.id) !== -1; });

        var listed = {};
        rows.forEach(function (r) { listed[r.id] = true; });
        pass.missingFromTable = fresh.filter(function (id) { return !listed[id]; });

        if (!fresh.length) return null;

        // 5. select and add
        return step([
          ['jakarta.faces.partial.ajax', 'true'],
          ['jakarta.faces.source', picker.dialogPrefix + '-addItemsButton'],
          ['jakarta.faces.partial.execute', picker.dialogPrefix + '-dialogContent'],
          ['jakarta.faces.partial.render', picker.dialogPrefix + '-vComp'],
          [picker.dialogPrefix + '-addItemsButton', picker.dialogPrefix + '-addItemsButton'],
          [picker.radio, picker.scope.value],
          [table + '-refIdColumn-filter', searchTerm || ''],
          [table + '-ownerColumn-filter', ''],
          [table + '-ouColumn-filter', ''],
          [table + '-statusColumn-filter', ''],
          [table + '_selection', fresh.join(',')],
        ]);
      })
      .then(function (res) {
        if (!res) return pass;
        var check = inspect(res);
        pass.ok = check.ok;
        pass.problems = check.problems;
        var linked = pass.selectedIds.filter(function (id) {
          return isLinkedInResponse(res.text, id);
        });
        pass.linkedCount = linked.length;
        linked.forEach(function (id) { pass.linkedLookup[id] = true; });
        return pass;
      });
  }

  /*
   * The searches for one finding. A queue written by an older version of the
   * script holds only the raw cell, so it is split here as well.
   */
  function searchesOf(finding) {
    if (finding.assetSearches && finding.assetSearches.length) return finding.assetSearches;
    if (!finding.assetSearch) return [];
    return String(finding.assetSearch).split(';')
      .map(function (p) { return p.replace(/\s+/g, ' ').trim(); })
      .filter(Boolean);
  }

  /*
   * Links the finding's assets.
   *
   * Explicit row keys are one pass; the searches then only bring them into
   * range, so the first one is used as the filter. With no row keys, every
   * ";"-separated search runs on its own and what each matches is added, up to
   * five per search. The picker is re-opened for each pass because adding
   * closes it.
   *
   * It is sequential on purpose: these are writes against one conversation.
   */
  function linkAssetsIn(ctx, assetIds, searchTerms) {
    var terms = searchTerms == null ? [] : [].concat(searchTerms).filter(Boolean);
    var result = {
      dialogPrefix: null,
      scope: null,
      problems: [],
      ok: true,
      requested: 0,
      linkedCount: 0,
      selectedIds: [],
      selectedRows: [],
      missingFromTable: [],
      visibleRows: 0,
      passes: [],
      /*
       * What the final add sent. The save echoes the dialog state, and only
       * this last selection is still in the table's model — ids matched by an
       * earlier search are gone from it, so echoing the union could make the
       * save fail on a selection it cannot decode.
       */
      lastSelection: [],
    };

    var plan = assetIds.length
      ? [{ ids: assetIds, term: terms.length ? terms[0] : null }]
      : terms.map(function (t) { return { ids: [], term: t }; });

    if (assetIds.length && terms.length > 1) {
      result.problems.push(
        'The assets column names row keys, so only the first of ' + terms.length +
          ' searches was used — as the picker filter. Clear the assets column to run them all.'
      );
    }
    if (!plan.length) return Promise.resolve(result);

    /*
     * The picker is opened once and then reused for the finding's other
     * searches. Opening it costs three requests -- open, load the content,
     * widen the scope -- and none of that changes between two searches of the
     * same issue, so a three-search finding goes from fifteen requests to
     * nine.
     *
     * Reusing it is a guess about the application rather than something the
     * capture proves, so it is a guess that checks itself: if a reused picker
     * fails, it is opened again from scratch and that search is retried once.
     * The slow path is then exactly what it was before, and the output says
     * the reuse did not hold so it can be taken out again.
     */
    var opened = null;

    function collect(pass) {
      result.passes.push(pass);
      result.visibleRows += pass.visibleRows;
      result.selectedIds = result.selectedIds.concat(pass.selectedIds);
      result.selectedRows = result.selectedRows.concat(pass.selectedRows);
      result.missingFromTable = result.missingFromTable.concat(pass.missingFromTable);
      result.linkedCount += pass.linkedCount;
      result.requested += pass.selectedIds.length;
      if (pass.selectedIds.length) result.lastSelection = pass.selectedIds;
      if (!pass.ok) result.ok = false;
      pass.problems.forEach(function (p) {
        if (result.problems.indexOf(p) === -1) result.problems.push(p);
      });
    }

    /*
     * `known` carries what an earlier open found, so a dialog that answers a
     * second content-load with nothing is still recognised as usable.
     */
    function freshPicker(known) {
      return openAssetPicker(ctx, known || null).then(function (picker) {
        opened = picker;
        result.dialogPrefix = picker.dialogPrefix;
        result.scope = picker.scope;
        return picker;
      });
    }

    /*
     * A search this run has already made is answered from what it matched
     * then, which skips the question and leaves only the write. The add
     * response says which ids came back linked, so the skip is checked rather
     * than trusted: anything missing is linked again the long way.
     */
    function withShortcut(picker, item) {
      var known = shortcutWorks && !item.ids.length
        ? assetSearchCache[searchKey(item.term)]
        : null;
      if (!known) return linkOnePass(picker, item.ids, item.term, result.selectedIds);

      return linkOnePass(picker, item.ids, item.term, result.selectedIds, { knownRows: known })
        .then(function (pass) {
          var missing = pass.selectedIds.filter(function (id) {
            return !pass.linkedLookup[id];
          });
          if (!missing.length) {
            traffic.saved++;
            return pass;
          }
          /*
           * The selection did not resolve without the question being asked, so
           * this deployment needs it. Link what is missing the long way and
           * stop taking the shortcut for the rest of the run.
           */
          result.shortcutFailed = (result.shortcutFailed || 0) + 1;
          shortcutWorks = false;
          return linkOnePass(picker, missing, item.term, result.selectedIds)
            .then(function (second) {
              second.alreadyLinked = pass.alreadyLinked;
              second.selectedRows = pass.selectedRows;
              second.linkedCount += pass.linkedCount;
              second.selectedIds = pass.selectedIds;
              return second;
            });
        });
    }

    function runPass(item) {
      var previous = opened;
      return (previous ? Promise.resolve(previous) : freshPicker())
        .then(function (picker) { return withShortcut(picker, item); })
        .then(collect)
        .catch(function (e) {
          // nothing to retry: a fresh picker, or a search that is simply wrong
          if (!previous || e.findingFault) throw e;
          result.reopened = (result.reopened || 0) + 1;
          traffic.saved -= 3;
          return freshPicker(previous)
            .then(function (picker) { return withShortcut(picker, item); })
            .then(collect);
        });
    }

    return plan.reduce(function (chain, item) {
      return chain.then(function () { return runPass(item); });
    }, Promise.resolve()).then(function () {
      // three requests not sent for every search after the first
      traffic.saved += Math.max(0, plan.length - 1) * 3;
      return result;
    });
  }

  /* -------------------------------------------------------------- the payload */

  function buildSavePayload(finding) {
    var pairs = serializeForm();

    pairs = override(pairs, namedBySuffix(SUFFIX.title).getAttribute('name'), finding.title);
    pairs = override(pairs, namedBySuffix(SUFFIX.severity).getAttribute('name'), finding.severity);
    pairs = override(pairs, namedBySuffix(SUFFIX.description).getAttribute('name'), finding.descriptionHtml);

    var handling = namedBySuffix(SUFFIX.handling, { optional: true });
    if (handling) pairs = override(pairs, handling.getAttribute('name'), finding.handling);

    if (finding.due) {
      var dueEl = namedBySuffix(SUFFIX.due);
      var max = (dueEl.value || '').trim().split(' ')[0];
      if (max && laterThan(finding.due, max)) {
        throw new Error(
          'due ' + finding.due + ' is later than the latest date this form accepts (' + max + ').'
        );
      }
      pairs = override(pairs, dueEl.getAttribute('name'), finding.due);
    }

    /*
     * Identifikationsquelle. Always sent — the form prefills it blank, and a
     * draft filed with no source is the bug this guards against.
     */
    var cat = namedBySuffix(SUFFIX.category, { optional: true });
    if (!cat) {
      throw new Error(
        'This page has no Identifikationsquelle field (looked for a name ending "' +
          SUFFIX.category + '"). Run Self-check: the component ids have moved.'
      );
    }
    pairs = override(pairs, cat.getAttribute('name'), finding.category);

    if (finding.resolvedOwner || finding.resolvedOu) {
      var alloc = allocationIds(liveCtx());
      if (finding.resolvedOwner) {
        pairs = override(pairs, alloc.owner.input, finding.resolvedOwner.label);
        pairs = override(pairs, alloc.owner.hidden, finding.resolvedOwner.id);
      }
      if (finding.resolvedOu) {
        pairs = override(pairs, alloc.orgUnit.input, finding.resolvedOu.label);
        pairs = override(pairs, alloc.orgUnit.hidden, finding.resolvedOu.id);
      }
    }

    // Mirror the dialog state the application sends alongside a linked asset.
    if (finding.assets.length && finding.assetDialogPrefix) {
      pairs = override(
        pairs,
        finding.assetDialogPrefix + '-selectionScopeRadio',
        finding.assetScope || SCOPE_FALLBACK
      );
      pairs = override(
        pairs,
        finding.assetDialogPrefix + '-table_selection',
        (finding.assetSelectionEcho || finding.assets).join(',')
      );
    }

    var save = saveButtonName();
    var head = [
      ['jakarta.faces.partial.ajax', 'true'],
      ['jakarta.faces.source', save],
      ['jakarta.faces.partial.execute', 'contentForm'],
      ['jakarta.faces.partial.render', 'contentForm'],
      [save, save],
    ];
    return { pairs: head.concat(pairs), saveName: save };
  }

  function laterThan(a, b) {
    var pa = a.split('.').reverse().join('');
    var pb = b.split('.').reverse().join('');
    return pa > pb;
  }

  /* ------------------------------------------------------------- bulk engine */

  var QUEUE_KEY = 'grcDraftQueue';
  /*
   * The prefix outlives the tab on purpose: it belongs to a project, not a
   * sitting. It is shown in the panel, in every dry run and in the batch
   * confirmation, so a remembered one cannot be applied without being seen.
   */
  var PREFIX_KEY = 'grcTitlePrefix';
  var MAX_AUTOMATIC = 30;

  function titlePrefix() {
    if (ui.prefix) return ui.prefix.value;
    try {
      return localStorage.getItem(PREFIX_KEY) || '';
    } catch (e) {
      return '';
    }
  }

  function rememberPrefix(value) {
    try {
      if (value.trim() === '') localStorage.removeItem(PREFIX_KEY);
      else localStorage.setItem(PREFIX_KEY, value);
    } catch (e) {
      /* a blocked localStorage only costs the remembering */
    }
  }

  function loadQueue() {
    try {
      var raw = sessionStorage.getItem(QUEUE_KEY);
      if (!raw) return null;
      var q = JSON.parse(raw);
      return q && q.findings && q.index < q.findings.length ? q : null;
    } catch (e) {
      return null;
    }
  }

  function saveQueue(q) {
    try {
      if (!q || q.index >= q.findings.length) sessionStorage.removeItem(QUEUE_KEY);
      else sessionStorage.setItem(QUEUE_KEY, JSON.stringify(q));
    } catch (e) {
      /* a full or blocked sessionStorage only costs the resume hint */
    }
  }

  /* JSF returns whole pages wrapped in <update><![CDATA[ ... ]]></update>. */
  function docFromResponse(text) {
    var html = text;
    if (text.indexOf('<partial-response') !== -1) {
      var updates = [];
      var re = /<update id="[^"]*"><!\[CDATA\[([\s\S]*?)\]\]><\/update>/g;
      var m;
      while ((m = re.exec(text)) !== null) updates.push(m[1]);
      updates.sort(function (a, b) { return b.length - a.length; });
      if (updates.length && updates[0].indexOf('<form') !== -1) html = updates[0];
    }
    return new DOMParser().parseFromString(html, 'text/html');
  }

  function viewStateOf(text, doc) {
    var m = /<update id="[^"]*ViewState[^"]*"><!\[CDATA\[([^\]]+)\]\]><\/update>/.exec(text);
    if (m) return m[1];
    var el = doc.querySelector('input[name="jakarta.faces.ViewState"]');
    if (!el || !el.value) throw new Error('No ViewState in the response.');
    return el.value;
  }

  function formOf(doc) {
    var f = doc.getElementById('contentForm');
    if (!f) throw new Error('The response contained no #contentForm.');
    return f;
  }

  function actionOf(doc) {
    var f = formOf(doc);
    var action = f.getAttribute('action');
    if (!action) throw new Error('#contentForm in the response has no action.');
    return sameOrigin(action);
  }

  /*
   * True for a field the browser would not have submitted.
   *
   * Dialogs declared appendTo="@(body)" are moved out of the form when their
   * widget initialises, so the real page never serializes them. A document
   * that was only fetched and parsed has run no widget code, so they are still
   * sitting inside the form markup — and submitting them is not harmless: the
   * "attach a link" dialog holds two fields marked required, and sending them
   * empty fails validation and silently saves nothing.
   */
  function isRelocatedAtRuntime(el) {
    var node = el.parentNode;
    while (node && node.nodeType === 1) {
      var cls = node.getAttribute && node.getAttribute('class');
      if (cls && /\b(ui-dialog|ui-overlaypanel)\b/.test(cls)) return true;
      node = node.parentNode;
    }
    return false;
  }

  /* Same rules as serializeForm, but over a fetched document. */
  function serializeDoc(doc) {
    var pairs = [];
    var els = formOf(doc).querySelectorAll('input, select, textarea');
    for (var i = 0; i < els.length; i++) {
      var el = els[i];
      var name = el.getAttribute('name');
      if (!name || el.disabled) continue;
      var type = (el.getAttribute('type') || '').toLowerCase();
      if (type === 'submit' || type === 'button' || type === 'reset' || type === 'image' || type === 'file') continue;
      if ((type === 'checkbox' || type === 'radio') && !el.hasAttribute('checked')) continue;
      if (isRelocatedAtRuntime(el)) continue;

      if (el.tagName === 'SELECT') {
        var opt = el.querySelector('option[selected]') || el.querySelector('option');
        pairs.push([name, opt ? opt.getAttribute('value') || '' : '']);
        continue;
      }

      var value = el.getAttribute('value') || '';
      // An empty required field is better left out than sent blank: absent is
      // what the application's own request does, and blank fails validation.
      if (value === '' && el.getAttribute('data-p-required') === 'true') continue;

      pairs.push([name, value]);
    }
    return pairs;
  }

  function oneBySuffix(doc, suffix, what) {
    var hits = [];
    var all = formOf(doc).querySelectorAll('[id]');
    for (var i = 0; i < all.length; i++) {
      var id = all[i].id;
      if (id && id.length >= suffix.length && id.slice(-suffix.length) === suffix) hits.push(id);
    }
    if (hits.length !== 1) {
      throw new Error(
        'Expected one ' + what + ' (id ending "' + suffix + '"), found ' + hits.length +
          (hits.length ? ': ' + hits.join(', ') : '')
      );
    }
    return hits[0];
  }

  /*
   * Walks the application's own new-issue path, parsing each response for the
   * next step's ViewState and conversation id:
   *
   *   GET  issue list  ->  POST "+ Add"  ->  POST "Next"  ->  blank edit form
   */
  /*
   * A save that quietly does nothing still answers 200 with a re-rendered
   * form, so the response alone cannot be trusted. Two things change when an
   * issue is really persisted: the title comes back as the field's value, and
   * the number stops reading as the "generated automatically" placeholder.
   *
   * The title check is the primary one because it does not depend on the
   * interface language.
   */
  function verifySaved(res, finding) {
    var problems = [];
    var doc = null;
    try {
      doc = docFromResponse(res.text);
    } catch (e) {
      problems.push('The response could not be parsed, so the save is unconfirmed.');
      return problems;
    }

    var titleField = null;
    var form = doc.getElementById('contentForm');
    if (form) {
      var all = form.querySelectorAll('[name]');
      for (var i = 0; i < all.length; i++) {
        var n = all[i].getAttribute('name');
        if (n && n.slice(-SUFFIX.title.length) === SUFFIX.title) {
          titleField = all[i];
          break;
        }
      }
    }

    if (!titleField) {
      problems.push('The response has no title field, so the save is unconfirmed.');
    } else if ((titleField.getAttribute('value') || '') !== finding.title) {
      problems.push(
        'The saved page shows the title as "' + (titleField.getAttribute('value') || '') +
          '" rather than "' + finding.title + '", so nothing was stored.'
      );
    }

    // Still the placeholder means no number was ever assigned.
    if (res.text.indexOf('Automatisch generiert') !== -1) {
      problems.push('The issue number still reads as the placeholder, so nothing was stored.');
    }

    return problems;
  }

  /* ------------------------------------------------------- the issue mapping */

  /*
   * What the GRC-Tool called the issue once it stored it.
   *
   * Saving assigns the number the rest of the world cites — "F12345" in the
   * "Nummer" field — and a deep link carrying the internal id beside it. Until
   * then the field reads "<Automatisch generiert>", which is how a draft that
   * was never stored is told from one that was.
   *
   * The report needs that number, so it is read out of the save response and
   * kept against the title it was filed under.
   */
  var NUMBER_SUFFIX = 'referenceIdField-vCompReadOnly';
  var DEEPLINK_SUFFIX = 'referenceIdField-issueDeepLink';
  var PLACEHOLDER = 'Automatisch generiert';

  function issueIdFrom(res) {
    var doc;
    try {
      doc = docFromResponse(res.text);
    } catch (e) {
      return null;
    }

    var field = doc.querySelector('[id$="' + NUMBER_SUFFIX + '"]');
    var number = field ? (field.textContent || '').replace(/\s+/g, ' ').trim() : '';
    if (!number || number.indexOf(PLACEHOLDER) !== -1) return null;

    /*
     * Beside the number is a link to the issue itself. Its id is what the
     * report cites, and the link is written out whole: this script is the only
     * part of the chain that knows which installation it is talking to, so
     * resolving it here keeps the host out of the converter and out of the
     * repository.
     */
    var link = doc.querySelector('[id$="' + DEEPLINK_SUFFIX + '"]');
    var href = link ? link.getAttribute('href') || '' : '';
    var internal = (/[?&]identifier=(\d+)/.exec(href) || [])[1] || '';

    var url = '';
    if (href) {
      try {
        url = new URL(href, location.href).href;
      } catch (e) {
        url = '';
      }
    }

    return { grcId: number, internalId: internal, url: url };
  }

  /*
   * The collected mapping, in localStorage so it survives the page loads that
   * creating the next issue causes, and so closing the tab before downloading
   * it does not throw the run away.
   */
  var MAP_KEY = 'grcIssueMapping';
  var MAP_COLUMNS = ['title', 'raw title', 'grc id', 'internal id', 'url'];

  function loadMapping() {
    try {
      var raw = localStorage.getItem(MAP_KEY);
      var rows = raw ? JSON.parse(raw) : [];
      return Object.prototype.toString.call(rows) === '[object Array]' ? rows : [];
    } catch (e) {
      return [];
    }
  }

  function storeMapping(rows) {
    try {
      localStorage.setItem(MAP_KEY, JSON.stringify(rows));
    } catch (e) {
      /* a full or blocked store is not worth failing an import over */
    }
  }

  /*
   * Which project a row belongs to, so last week's numbers do not turn up in
   * this week's count. The title prefix names the project, so it is what the
   * rows are grouped by: re-running the same project after a failure keeps
   * adding to the same set, and switching project switches the set.
   *
   * Rows written before this existed carry no prefix and count as the
   * unprefixed set, which is where they would have been filed anyway.
   */
  function rowPrefix(row) {
    return String(row.prefix == null ? '' : row.prefix).trim();
  }

  function rowsForPrefix(rows, prefix) {
    var wanted = String(prefix == null ? '' : prefix).trim();
    return rows.filter(function (r) { return rowPrefix(r) === wanted; });
  }

  /* One row per title within a project. Filing it again replaces its number. */
  function rememberIssue(finding, id) {
    if (!id) return loadMapping();
    var prefix = titlePrefix().trim();
    var rows = loadMapping().filter(function (r) {
      return !(r.title === finding.title && rowPrefix(r) === prefix);
    });
    rows.push({
      title: finding.title,
      rawTitle: finding.rawTitle || finding.title,
      grcId: id.grcId,
      internalId: id.internalId,
      url: id.url || '',
      prefix: prefix,
    });
    storeMapping(rows);
    return rows;
  }

  function mappingCsv(rows) {
    return window.GrcCsv.toCsv(
      rows.map(function (r) {
        return {
          'title': r.title,
          'raw title': r.rawTitle,
          'grc id': r.grcId,
          'internal id': r.internalId,
          'url': r.url || '',
        };
      }),
      MAP_COLUMNS
    );
  }

  function download(name, text, type) {
    // the byte order mark keeps Excel from mangling accents
    var blob = new Blob(['\ufeff' + text], { type: type || 'text/csv;charset=utf-8' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  }

  /* Enough of a response to tell one failure from another without a capture. */
  function describe(res) {
    var doc;
    try {
      doc = docFromResponse(res.text);
    } catch (e) {
      return 'HTTP ' + res.status + ', ' + res.text.length + ' bytes, unparseable';
    }
    var title = doc.querySelector('title');
    var form = doc.getElementById('contentForm');
    return (
      'HTTP ' + res.status +
      ', ' + res.text.length + ' bytes' +
      ', title "' + (title ? title.textContent.trim().slice(0, 60) : '(none)') + '"' +
      ', contentForm ' + (form ? 'present, action ' + (form.getAttribute('action') || '(none)') : 'MISSING')
    );
  }

  function createBlankIssue() {
    var listUrl = sameOrigin('/action/issue/home.xhtml');

    return fetch(listUrl, { credentials: 'same-origin' })
      .then(function (r) {
        return r.text().then(function (text) {
          if (!r.ok) {
            throw new Error('Could not load the issue list: HTTP ' + r.status + ' from ' + listUrl);
          }
          return text;
        });
      })
      .then(function (text) {
        var doc = docFromResponse(text);
        var addId = oneBySuffix(doc, '-addButton', 'new-issue button');
        var pairs = serializeDoc(doc)
          .filter(function (p) { return p[0] !== 'jakarta.faces.ViewState'; })
          .concat([
            [addId, ''],
            ['jakarta.faces.ViewState', viewStateOf(text, doc)],
          ]);
        return post(actionOf(doc), body(pairs), { 'faces-request': '' });
      })
      .then(function (res) {
        var check = inspect(res);
        if (!check.ok) {
          throw new Error(
            'Opening the new-issue form failed: ' + check.problems.join('; ') +
              '\n        response: ' + describe(res)
          );
        }
        var doc = docFromResponse(res.text);
        var nextId = oneBySuffix(doc, '-nextButton', '"Next" button');
        var pairs = serializeDoc(doc)
          .filter(function (p) { return p[0] !== 'jakarta.faces.ViewState'; })
          .concat([
            ['jakarta.faces.ViewState', viewStateOf(res.text, doc)],
          ]);
        var head = [
          ['jakarta.faces.partial.ajax', 'true'],
          ['jakarta.faces.source', nextId],
          ['jakarta.faces.partial.execute', '@all'],
          [nextId, nextId],
        ];
        return post(actionOf(doc), body(head.concat(pairs)));
      })
      .then(function (res) {
        var check = inspect(res);
        if (!check.ok) {
          throw new Error(
            'Creating the issue failed: ' + check.problems.join('; ') +
              '\n        response: ' + describe(res)
          );
        }
        var doc = docFromResponse(res.text);
        return { doc: doc, url: actionOf(doc), viewState: viewStateOf(res.text, doc) };
      });
  }

  /*
   * Builds the save payload for an issue that lives in a fetched document
   * rather than in the page. Pure: it sends nothing, which is what lets a test
   * assert the payload against the captured form.
   */
  function fetchedPayload(ctx, finding) {
    var doc = ctx.doc;

    function need(suffix) {
      var hits = [];
      var all = formOf(doc).querySelectorAll('[name]');
      for (var i = 0; i < all.length; i++) {
        var n = all[i].getAttribute('name');
        if (n && n.length >= suffix.length && n.slice(-suffix.length) === suffix) hits.push(n);
      }
      if (hits.length !== 1) {
        throw new Error('Expected one field ending "' + suffix + '", found ' + hits.length);
      }
      return hits[0];
    }

    var pairs = serializeDoc(doc).filter(function (p) { return p[0] !== 'jakarta.faces.ViewState'; });
    pairs = override(pairs, need(SUFFIX.title), finding.title);
    pairs = override(pairs, need(SUFFIX.severity), finding.severity);
    pairs = override(pairs, need(SUFFIX.description), finding.descriptionHtml);
    pairs = override(pairs, need(SUFFIX.handling), finding.handling);
    if (finding.due) pairs = override(pairs, need(SUFFIX.due), finding.due);
    // Identifikationsquelle, always sent — see buildSavePayload
    pairs = override(pairs, need(SUFFIX.category), finding.category);

    if (finding.resolvedOwner || finding.resolvedOu) {
      var alloc = allocationIds(ctx);
      if (finding.resolvedOwner) {
        pairs = override(pairs, alloc.owner.input, finding.resolvedOwner.label);
        pairs = override(pairs, alloc.owner.hidden, finding.resolvedOwner.id);
      }
      if (finding.resolvedOu) {
        pairs = override(pairs, alloc.orgUnit.input, finding.resolvedOu.label);
        pairs = override(pairs, alloc.orgUnit.hidden, finding.resolvedOu.id);
      }
    }

    if (finding.assets.length && finding.assetDialogPrefix) {
      pairs = override(
        pairs,
        finding.assetDialogPrefix + '-selectionScopeRadio',
        finding.assetScope || SCOPE_FALLBACK
      );
      pairs = override(
        pairs,
        finding.assetDialogPrefix + '-table_selection',
        (finding.assetSelectionEcho || finding.assets).join(',')
      );
    }

    var save = oneBySuffix(doc, SAVE_SUFFIX, 'save button');
    FORBIDDEN.forEach(function (w) {
      if (save.toLowerCase().indexOf(w.toLowerCase()) !== -1) {
        throw new Error('Refusing to use "' + save + '" as the save action.');
      }
    });

    var head = [
      ['jakarta.faces.partial.ajax', 'true'],
      ['jakarta.faces.source', save],
      ['jakarta.faces.partial.execute', 'contentForm'],
      ['jakarta.faces.partial.render', 'contentForm'],
      [save, save],
    ];
    return { pairs: head.concat(pairs).concat([['jakarta.faces.ViewState', ctx.viewState]]), saveName: save };
  }

  /*
   * Fills a freshly created issue that lives in a fetched document rather than
   * in the page, then saves it as a draft.
   */
  function saveIntoFetched(ctx, finding) {
    var pairs = fetchedPayload(ctx, finding).pairs;

    return post(ctx.url, body(pairs)).then(function (res) {
      var check = inspect(res);
      var unconfirmed = check.ok ? verifySaved(res, finding) : [];
      if (!check.ok || unconfirmed.length) {
        throw new Error(
          check.problems.concat(unconfirmed).join('; ') +
            (check.notes.length ? '\n        ' + check.notes.join('\n        ') : '') +
            '\n        response: ' + describe(res)
        );
      }
      // the number the report has to cite, read from the page that stored it
      return issueIdFrom(res);
    });
  }

  /* "3 min 20 s", so a run's cost reads at a glance. */
  function elapsed(since) {
    var seconds = Math.round((Date.now() - since) / 1000);
    if (seconds < 60) return seconds + ' s';
    return Math.floor(seconds / 60) + ' min ' + (seconds % 60) + ' s';
  }

  function createAll(findings) {
    var done = [];
    var index = 0;
    var startedAt = Date.now();
    var startedWith = traffic.sent;
    var savedAtStart = traffic.saved;

    function trafficLine() {
      var sent = traffic.sent - startedWith;
      var saved = traffic.saved - savedAtStart;
      return sent + ' request(s) in ' + elapsed(startedAt) +
        (saved > 0 ? ', ' + saved + ' avoided by reusing lookups and the asset picker' : '');
    }

    function step() {
      if (index >= findings.length) return Promise.resolve();
      var finding = findings[index];
      var label = index + 1 + '/' + findings.length;
      append('[' + label + '] ' + finding.title);

      return createBlankIssue()
        .then(function (ctx) {
          // Owner, unit and assets belong to this finding, so they are
          // resolved and linked against this issue's own freshly created form.
          return resolveAllocation(ctx, finding)
            .then(function () {
              var searches = searchesOf(finding);
              if (!finding.assets.length && !searches.length) return null;
              return linkAssetsIn(ctx, finding.assets, searches).then(function (r) {
                finding.assetDialogPrefix = r.dialogPrefix;
                if (r.scope) finding.assetScope = r.scope.value;
                if (r.lastSelection.length) finding.assetSelectionEcho = r.lastSelection;
                if (r.selectedIds && r.selectedIds.length) finding.assets = r.selectedIds;
                if (r.scope) append('        ' + scopeNote(r.scope));
                if (r.reopened) {
                  append('        the asset picker had to be reopened ' + r.reopened +
                    ' time(s); reusing it did not hold here');
                }
                if (r.shortcutFailed) {
                  append('        a repeated search could not be answered from the first ' +
                    'one; asking again from here on');
                }
                (r.passes || []).forEach(function (pass) {
                  if (!pass.term) return;
                  append('        search "' + pass.term + '": ' + pass.visibleRows + ' hit(s), ' +
                    pass.selectedIds.length + ' added' +
                    (pass.alreadyLinked ? ', ' + pass.alreadyLinked + ' already linked' : ''));
                });
                (r.selectedRows || []).forEach(function (row) {
                  append('        + ' + row.id + '  ' + row.label + (row.status ? '  [' + row.status + ']' : ''));
                });
                if (r.linkedCount < r.requested || r.problems.length) {
                  append('        ' + r.linkedCount + '/' + r.requested + ' assets linked' +
                    (r.problems.length ? ' (' + r.problems.join('; ') + ')' : ''));
                  if (r.missingFromTable && r.missingFromTable.length) {
                    append('        not in the picker (' + r.visibleRows + ' rows listed): ' +
                      r.missingFromTable.join(', '));
                    append('        add an "asset search" column with what you would type to find them');
                  }
                }
              });
            })
            .then(function () { return saveIntoFetched(ctx, finding); });
        })
        .then(function (id) {
          done.push(finding.title);
          if (id) {
            rememberIssue(finding, id);
            refreshMappingButton();
            append('        saved as draft ' + id.grcId + ' (confirmed: the title came back)');
          } else {
            append('        saved as draft (confirmed: the title came back)');
            append('        but the issue number could not be read, so it is not in the mapping');
          }
          index++;
          // A short gap keeps the conversation handling calm between issues.
          return new Promise(function (r) { setTimeout(r, 400); }).then(step);
        })
        .catch(function (e) {
          append('        FAILED: ' + e.message);
          append('');
          append('Stopped at ' + label + '. ' + done.length + ' draft(s) were created:');
          done.forEach(function (t) { append('  - ' + t); });
          append('');
          append('Nothing after this point was sent. Fix the cause and re-run');
          append('with the remaining findings.');
          append('');
          append(trafficLine() + ' before it stopped.');
          throw e;
        });
    }

    return step().then(function () {
      append('');
      append('All ' + done.length + ' draft(s) created. None were activated.');
      append('Review them in the issue list and activate the ones you want.');
      append('');
      append(trafficLine() + '.');
    });
  }

  /* --------------------------------------------------------------- self-check */

  /*
   * Runs the selector assertions against the page you are looking at.
   *
   * This is the canary for an application upgrade: generated component ids get
   * renumbered, and if a field stops resolving to exactly one submittable
   * element the tool must not be used until the suffix is fixed.
   */
  function selfCheck() {
    var results = [];
    function check(label, fn) {
      try {
        var note = fn();
        results.push({ ok: true, label: label, note: note || '' });
      } catch (e) {
        results.push({ ok: false, label: label, note: e.message });
      }
    }

    check('page has #contentForm', function () {
      return form().getAttribute('action');
    });

    check('ViewState present', function () {
      return viewState().slice(0, 24) + '...';
    });

    check('POST target and cid resolve', function () {
      var url = postUrl();
      if (url.indexOf('cid=') === -1) throw new Error('no cid in the form action: ' + url);
      return url;
    });

    Object.keys(SUFFIX).forEach(function (field) {
      check('"' + field + '" resolves to one field', function () {
        var hits = namedBySuffix(SUFFIX[field], { many: true, optional: true }) || [];
        if (hits.length !== 1) {
          throw new Error(
            hits.length + ' matches for "' + SUFFIX[field] + '"' +
              (hits.length ? ': ' + hits.map(function (h) { return h.getAttribute('name'); }).join(', ') : '')
          );
        }
        return hits[0].getAttribute('name');
      });
    });

    check('two allocation autocompletes', function () {
      var a = allocationIds(liveCtx());
      return 'owner field ' + a.owner.hidden + '\n         unit field  ' + a.orgUnit.hidden;
    });

    check('save button found and is not delete/launch', function () {
      return saveButtonName();
    });

    check('delete button is never our target', function () {
      var del = document.querySelector('[id$="-actionDeleteButton"]');
      var save = saveButtonName();
      if (del && del.id === save) throw new Error('save resolved to the delete button');
      return del ? 'delete button exists at ' + del.id + ' (untouched)' : 'no delete button on this page';
    });

    var starting = namedBySuffix('startingPointSeverityField_input', { many: true, optional: true }) || [];
    results.push({
      ok: true,
      label: 'Ausgangslage (system-managed)',
      note: starting.length
        ? 'present (' + starting.length + ') — already saved once; it is never overwritten'
        : 'absent — fresh draft, as expected',
    });

    var failed = results.filter(function (r) { return !r.ok; });
    var lines = [
      failed.length ? 'SELF-CHECK FAILED — do not use the importer on this page.' : 'Self-check passed.',
      '',
    ];
    results.forEach(function (r) {
      lines.push((r.ok ? '  ok   ' : '  FAIL ') + r.label + (r.note ? '\n         ' + r.note : ''));
    });
    if (failed.length) {
      lines.push('', 'The application was probably updated and the component ids moved.');
      lines.push('Fix the suffix constants in src/grc-draft.js before importing anything.');
    }
    show(lines.join('\n'));
  }

  /* -------------------------------------------------------------------- the UI */

  var ui = {};

  function style(el, css) {
    Object.keys(css).forEach(function (k) { el.style[k] = css[k]; });
    return el;
  }

  function panel() {
    if (ui.root) return ui.root;
    var root = document.createElement('div');
    style(root, {
      position: 'fixed', right: '16px', bottom: '16px', zIndex: '99999',
      width: '440px', maxHeight: '70vh', overflow: 'auto', display: 'none',
      background: '#fff', border: '1px solid #888', borderRadius: '6px',
      boxShadow: '0 6px 24px rgba(0,0,0,.25)', font: '12px/1.45 monospace',
      padding: '12px', color: '#222',
    });
    root.innerHTML =
      '<div style="font:bold 13px sans-serif;margin-bottom:8px">Finding import (draft only)</div>' +
      '<label style="display:block;font:12px sans-serif;margin-bottom:8px">' +
      'Title prefix, added to every title' +
      '<input data-role="prefix" placeholder="(RT-ProjectName)" ' +
      'style="width:100%;margin-top:3px;padding:4px 6px;font:12px monospace;' +
      'border:1px solid #999;border-radius:4px"></label>' +
      '<div data-role="out" style="white-space:pre-wrap;word-break:break-word"></div>' +
      '<div style="margin-top:10px;display:flex;gap:6px;flex-wrap:wrap">' +
      '<button data-role="save" style="font:12px sans-serif;padding:5px 9px">Save draft</button>' +
      '<button data-role="createall" style="font:12px sans-serif;padding:5px 9px">Create all</button>' +
      '<button data-role="fillone" style="font:12px sans-serif;padding:5px 9px">Fill this form</button>' +
      '<button data-role="selfcheck" style="font:12px sans-serif;padding:5px 9px">Self-check</button>' +
      '<button data-role="mapping" style="font:12px sans-serif;padding:5px 9px">Download mapping</button>' +
      '<button data-role="close" style="font:12px sans-serif;padding:5px 9px">Close</button>' +
      '</div>';
    document.body.appendChild(root);
    ui.root = root;
    ui.out = root.querySelector('[data-role="out"]');
    ui.prefix = root.querySelector('[data-role="prefix"]');
    try {
      ui.prefix.value = localStorage.getItem(PREFIX_KEY) || '';
    } catch (e) {
      ui.prefix.value = '';
    }
    ui.prefix.addEventListener('change', function () {
      rememberPrefix(ui.prefix.value);
      // the mapping is grouped by prefix, so the count follows this box
      refreshMappingButton();
    });
    ui.save = root.querySelector('[data-role="save"]');
    ui.createAll = root.querySelector('[data-role="createall"]');
    ui.fillOne = root.querySelector('[data-role="fillone"]');
    root.querySelector('[data-role="close"]').addEventListener('click', function () {
      root.style.display = 'none';
    });
    root.querySelector('[data-role="selfcheck"]').addEventListener('click', function () {
      selfCheck();
    });
    ui.mapping = root.querySelector('[data-role="mapping"]');
    ui.mapping.addEventListener('click', function (e) { downloadMapping(e); });
    refreshMappingButton();
    return root;
  }

  function show(text, opts) {
    var o = opts || {};
    panel().style.display = 'block';
    ui.out.textContent = text;

    ui.save.style.display = o.canSave ? '' : 'none';
    ui.save.disabled = false;

    var bulk = o.bundle && o.bundle.findings.length > 1;
    ui.createAll.style.display = bulk ? '' : 'none';
    ui.fillOne.style.display = bulk ? '' : 'none';
    ui.createAll.disabled = false;
    ui.fillOne.disabled = false;

    if (bulk) {
      var findings = o.bundle.findings;
      ui.createAll.textContent = 'Create all ' + findings.length;
      ui.fillOne.textContent = 'Fill this form';

      ui.createAll.onclick = function () {
        if (findings.length > MAX_AUTOMATIC) {
          append('\nRefusing ' + findings.length + ' in one go (limit ' + MAX_AUTOMATIC + ').');
          append('Split the file — a runaway batch is a lot to clean up.');
          return;
        }
        if (!window.confirm(
          'Create ' + findings.length + ' drafts in the GRC-Tool?\n\n' +
          'Title prefix: ' + (titlePrefix().trim() || '(none)') + '\n' +
          'First title:  ' + findings[0].title + '\n\n' +
          'Each one is saved as a draft and left for you to review.\n' +
          'Nothing is activated.'
        )) return;
        ui.createAll.disabled = true;
        ui.fillOne.disabled = true;
        append('\n--- creating ' + findings.length + ' drafts ---');
        createAll(findings).catch(function (e) { append('\nStopped: ' + e.message); });
      };

      ui.fillOne.onclick = function () {
        ui.createAll.disabled = true;
        ui.fillOne.disabled = true;
        saveQueue({ findings: findings, index: 0, prefix: titlePrefix() });
        resolveAllocationsFor([findings[0]])
          .then(function () { run(findings[0], { queue: true }); })
          .catch(function (e) { show('Stopped before sending anything.\n\n' + e.message); });
      };
    }
  }

  /* Resolves each finding's own owner and unit against the page you are on. */
  function resolveAllocationsFor(findings) {
    var ctx = liveCtx();
    return findings.reduce(function (chain, f) {
      return chain.then(function () { return resolveAllocation(ctx, f); });
    }, Promise.resolve());
  }

  function append(text) {
    ui.out.textContent += '\n' + text;
    ui.root.scrollTop = ui.root.scrollHeight;
  }

  /*
   * The mapping button says how many numbers are waiting, so it is obvious
   * whether a run collected anything before the report step needs it.
   */
  function refreshMappingButton() {
    if (!ui.mapping) return;
    var all = loadMapping();
    var prefix = titlePrefix().trim();
    var mine = rowsForPrefix(all, prefix).length;
    var others = all.length - mine;

    ui.mapping.textContent = mine ? 'Download mapping (' + mine + ')' : 'Download mapping';
    ui.mapping.disabled = mine === 0;
    ui.mapping.title = mine
      ? 'Writes a title-to-number CSV for the ' + mine + ' issue(s) filed under "' +
        (prefix || 'no prefix') + '"' +
        (others ? '. ' + others + ' from other prefixes are kept but left out' : '') +
        '. Shift-click to clear everything.'
      : (all.length
        ? 'Nothing filed under "' + (prefix || 'no prefix') + '" yet. ' + all.length +
          ' issue(s) are held under other prefixes.'
        : 'Nothing collected yet. Numbers are recorded as drafts are saved.');
  }

  function downloadMapping(event) {
    var all = loadMapping();
    if (!all.length) return;

    // shift-click clears everything, so the next project starts from nothing
    if (event && event.shiftKey) {
      if (!window.confirm('Forget all ' + all.length + ' collected issue number(s)?')) return;
      storeMapping([]);
      refreshMappingButton();
      append('\nMapping cleared.');
      return;
    }

    var prefix = titlePrefix().trim();
    var rows = rowsForPrefix(all, prefix);
    if (!rows.length) return;

    /*
     * Only this project's rows go in the file. A mapping carrying another
     * project's findings is not merely noise: where two projects share a
     * title, the converter cannot tell which number belongs to the report in
     * front of it and skips the line rather than guessing.
     */
    download('grc-mapping.csv', mappingCsv(rows));
    append(
      '\nMapping written for ' + rows.length + ' issue(s) under "' + (prefix || 'no prefix') + '":\n' +
        rows.map(function (r) { return '  ' + r.grcId + '  ' + r.title; }).join('\n') +
        (all.length > rows.length
          ? '\n\n' + (all.length - rows.length) + ' issue(s) under other prefixes were left out ' +
            'of the file.\nThey are still held; shift-click the button to clear everything.'
          : '') +
        '\n\nOpen convert.html, load this CSV and the report, and it writes\n' +
        '"GRC-Feststellung: <number>" into each finding Measures cell.'
    );
  }

  /*
   * Names the field as the form does and spells the value out, so the dry run
   * shows "RSO_IT_AUDIT  (Identifikationsquelle: IT-Audit)" rather than an
   * enum nobody can check at a glance.
   */
  function categoryLabel(value) {
    var labels = window.GrcFindingParser.CATEGORY_LABELS || {};
    return '  (Identifikationsquelle' + (labels[value] ? ': ' + labels[value] : '') + ')';
  }

  function preview(finding, built) {
    var lines = [
      'DRY RUN — nothing has been sent.',
      '',
      'prefix    ' + (titlePrefix().trim() || '(none)'),
      'title     ' + finding.title +
        (finding.rawTitle && finding.rawTitle !== finding.title ? '   <- prefix added' : ''),
      'severity  ' + finding.severity,
      'handling  ' + finding.handling,
      'due       ' + (finding.due || '(left as prefilled)'),
      'owner     ' + (finding.owner ? finding.owner + (finding.resolvedOwner ? '  -> id ' + finding.resolvedOwner.id : '  (will be resolved)') : '(left as prefilled)'),
      'ou        ' + (finding.ou
        ? finding.ou + (finding.resolvedOu ? '  -> id ' + finding.resolvedOu.id : '  (will be resolved)')
        : '(left as prefilled)'),
      'source    ' + finding.category + categoryLabel(finding.category),
      'assets    ' + (finding.assets.length ? finding.assets.join(', ') : '(none)'),
      'searches  ' + (searchesOf(finding).length
        ? searchesOf(finding).map(function (t) { return '"' + t + '"'; }).join('  +  ') +
          (finding.assets.length
            ? '   (only a filter: the assets column decides)'
            : '   each one runs on its own, up to ' + MAX_SEARCH_MATCHES + ' hits each')
        : '(none)'),
      '',
      'sections  ' + finding.sections.map(function (s) { return s.name; }).join(' / '),
      '',
      'description HTML (' + finding.descriptionHtml.length + ' chars):',
      finding.descriptionHtml,
      '',
      'POST ' + postUrl(),
      'source ' + built.saveName,
      built.pairs.length + ' parameters, ' + body(built.pairs).length + ' bytes',
      '',
      'Press "Save draft" to send it. The draft is NOT activated —',
      'review it in the tool and click "aktivieren" yourself.',
    ];
    return lines.join('\n');
  }

  function advanceQueue() {
    var q = loadQueue();
    if (!q) return;
    q.index++;
    saveQueue(q);
    if (q.index >= q.findings.length) {
      append('\nThat was the last of ' + q.findings.length + '. Queue finished.');
      return;
    }
    append(
      '\n' + q.index + ' of ' + q.findings.length + ' done. Create the next issue' +
      '\nin the usual way; the panel will offer finding ' + (q.index + 1) + ' there.'
    );
  }

  /* Offers the next queued finding on a blank form after a manual navigation. */
  function offerQueued() {
    var q = loadQueue();
    if (!q) return;
    var finding = q.findings[q.index];
    // Titles in a queue were already prefixed when the file was parsed, so the
    // box is restored to match rather than the titles being prefixed again.
    if (ui.prefix && typeof q.prefix === 'string') ui.prefix.value = q.prefix;
    show(
      'Queue: finding ' + (q.index + 1) + ' of ' + q.findings.length + '\n\n' +
        '  ' + finding.title + '\n' +
        '  severity ' + finding.severity + '\n\n' +
        'Press "Fill this form" to put it into the form you are on,\n' +
        'or Close to leave the queue alone.',
      { bundle: { defaults: {}, findings: q.findings } }
    );
    ui.createAll.style.display = 'none';
    ui.fillOne.textContent = 'Fill this form (' + (q.index + 1) + '/' + q.findings.length + ')';
    ui.fillOne.onclick = function () {
      ui.fillOne.disabled = true;
      resolveAllocationsFor([finding])
        .then(function () { run(finding, { queue: true }); })
        .catch(function (e) { show('Stopped before sending anything.\n\n' + e.message); });
    };
  }

  function bundleSummary(bundle) {
    var lines = [];
    if (Object.keys(bundle.defaults).length) {
      lines.push('Shared by every finding:');
      Object.keys(bundle.defaults).forEach(function (k) {
        lines.push('  ' + k.padEnd(9) + bundle.defaults[k]);
      });
      lines.push('');
    }
    lines.push('Title prefix: ' + (titlePrefix().trim() || '(none)'));
    lines.push('');
    lines.push(bundle.findings.length + ' finding(s):');
    bundle.findings.forEach(function (f, i) {
      lines.push(
        '  ' + String(i + 1).padStart(2) + '. [' + f.severity.replace('SEV_', '').padEnd(9) + '] ' + f.title
      );
      var searches = searchesOf(f);
      if (searches.length > 1) {
        lines.push('      ' + searches.length + ' asset searches: ' + searches.join(' | '));
      }
    });
    return lines.join('\n');
  }

  function runBundle(text, filename) {
    var bundle;
    try {
      rememberPrefix(titlePrefix());
      bundle = window.GrcFindingParser.parseAny(text, filename, window.GrcCsv, {
        titlePrefix: titlePrefix(),
      });
    } catch (e) {
      show('Could not read the file.\n\n' + e.message);
      return;
    }

    if (bundle.findings.length === 1) {
      run(bundle.findings[0]);
      return;
    }

    var owners = {};
    bundle.findings.forEach(function (f) { if (f.owner) owners[f.owner] = true; });
    var ownerNames = Object.keys(owners);

    var text2 = [
      'DRY RUN — nothing has been sent.',
      '',
      bundleSummary(bundle),
      '',
      ownerNames.length > 1
        ? 'NOTE: ' + ownerNames.length + ' different owners across the batch.'
        : ownerNames.length === 1
          ? 'Owner for all: ' + ownerNames[0] + ' (resolved once, reused)'
          : 'No owner set — each form keeps its prefilled owner.',
      '',
      '"Create all" walks the application\'s own new-issue path once per',
      'finding, saves each as a DRAFT, and stops at the first failure.',
      'Nothing is activated.',
      '',
      '"Fill this form" fills the blank form you are on with finding 1 and',
      'remembers the rest, so you can create each issue yourself and click',
      'again. Slower, but it uses the real UI for every step.',
    ].join('\n');

    show(text2, { bundle: bundle });
  }

  function run(finding, opts) {

    /*
     * A bad owner must not block the dry run: previewing is how you check a
     * file. It disables saving instead, so the failure is still loud.
     */
    var ownerStep = Promise.resolve(null);
    if (finding.owner || finding.ou) {
      show('Resolving ' + [finding.owner, finding.ou].filter(Boolean).join(' / ') + ' ...');
      ownerStep = resolveAllocation(liveCtx(), finding).then(
        function () { return null; },
        function (e) { return e.message; }
      );
    }

    ownerStep.then(function (ownerError) {
      var built;
      try {
        built = buildSavePayload(finding);
      } catch (e) {
        show('Stopped before sending anything.\n\n' + e.message);
        return;
      }

      var text = preview(finding, built);
      if (ownerError) {
        text =
          'OWNER NOT RESOLVED — saving is disabled.\n' +
          ownerError +
          '\n\nRemove the "owner:" line to keep whatever the form prefilled,\n' +
          'or correct the name. The rest of the dry run follows.\n\n' +
          text;
      }
      show(text, { canSave: !ownerError });

      ui.save.onclick = function () {
        ui.save.disabled = true;
        doSave(finding, opts || {});
      };
    });
  }

  function doSave(finding, opts) {
    append('\n--- sending ---');
    var step = Promise.resolve();

    var searches = searchesOf(finding);
    if (finding.assets.length || searches.length) {
      append('Linking assets ...');
      step = linkAssetsIn(liveCtx(), finding.assets, searches).then(function (r) {
        if (r.problems.length) {
          append('Asset linking reported: ' + r.problems.join('; '));
        }
        finding.assetDialogPrefix = r.dialogPrefix;
        if (r.scope) finding.assetScope = r.scope.value;
        if (r.lastSelection.length) finding.assetSelectionEcho = r.lastSelection;
        if (r.selectedIds && r.selectedIds.length) finding.assets = r.selectedIds;
        if (r.scope) append(scopeNote(r.scope));
        if (r.reopened) {
          append('The asset picker had to be reopened ' + r.reopened +
            ' time(s); reusing it did not hold here.');
        }
        if (r.shortcutFailed) {
          append('A repeated search could not be answered from the first one; ' +
            'asking again from here on.');
        }
        (r.passes || []).forEach(function (pass) {
          if (!pass.term) return;
          append('search "' + pass.term + '": ' + pass.visibleRows + ' hit(s), ' +
            pass.selectedIds.length + ' added' +
            (pass.alreadyLinked ? ', ' + pass.alreadyLinked + ' already linked' : ''));
        });
        (r.selectedRows || []).forEach(function (row) {
          append('  + ' + row.id + '  ' + row.label + (row.status ? '  [' + row.status + ']' : ''));
        });
        append('Asset step done (' + r.linkedCount + '/' + r.requested + ' linked).');
        if (r.missingFromTable && r.missingFromTable.length) {
          append('Not in the picker (' + r.visibleRows + ' rows listed): ' + r.missingFromTable.join(', '));
          append('Add an "asset search" column with what you would type to find them.');
        }
        if (r.linkedCount < r.requested) {
          append('WARNING: not every asset id appeared. The picker table is filter-driven,');
          append('so these ids may need a search term first. Check the Schutzobjekte list.');
        }
      });
    }

    step
      .then(function () {
        var built = buildSavePayload(finding);
        return post(postUrl(), body(built.pairs));
      })
      .then(function (res) {
        var check = inspect(res);
        var unconfirmed = check.ok ? verifySaved(res, finding) : [];
        if (check.ok && !unconfirmed.length) {
          var id = issueIdFrom(res);
          if (id) {
            rememberIssue(finding, id);
            refreshMappingButton();
            append('\nDraft saved as ' + id.grcId + ', and the page came back carrying the title.');
            append('Its number is in the mapping; "Download mapping" writes the CSV for the report.');
          } else {
            append('\nDraft saved, and the page came back carrying the title.');
            append('The issue number could not be read, so it is not in the mapping.');
          }
          check.notes.forEach(function (n) { append(n); });
          if (opts && opts.queue) advanceQueue();
          else append('\nReload the page to see it, then activate it manually when happy.');
        } else {
          append('\nThe save did NOT succeed:');
          check.problems.concat(unconfirmed).forEach(function (p) { append('  - ' + p); });
          check.notes.forEach(function (n) { append('  ' + n); });
          append('  ' + describe(res));
        }
      })
      .catch(function (e) {
        append('\nRequest failed: ' + e.message);
      });
  }

  /* ------------------------------------------------------------------ trigger */

  function onEditPage() {
    try {
      return !!(document.getElementById('contentForm') && namedBySuffix(SUFFIX.title, { optional: true }));
    } catch (e) {
      return false;
    }
  }

  function addButton() {
    if (document.getElementById('grc-import-btn') || !onEditPage()) return;

    var bar = document.createElement('div');
    bar.id = 'grc-import-btn';
    style(bar, {
      position: 'fixed', right: '16px', bottom: '16px', zIndex: '99998',
      display: 'flex', gap: '6px',
    });

    var chip = {
      font: '13px sans-serif', padding: '8px 12px', cursor: 'pointer',
      color: '#fff', border: 0, borderRadius: '5px',
    };

    var checkBtn = document.createElement('button');
    checkBtn.type = 'button';
    checkBtn.textContent = 'Self-check';
    checkBtn.title = 'Verify this page still matches what the importer expects';
    style(checkBtn, Object.assign({}, chip, { background: '#666' }));
    checkBtn.addEventListener('click', function () {
      selfCheck();
    });

    var btn = document.createElement('button');
    btn.type = 'button';
    btn.textContent = 'Import finding';
    style(btn, Object.assign({}, chip, { background: '#275' }));
    btn.addEventListener('click', function () {
      var picker = document.createElement('input');
      picker.type = 'file';
      picker.accept = '.csv,.tsv,.txt,.md,text/csv,text/plain';
      picker.addEventListener('change', function () {
        var file = picker.files && picker.files[0];
        if (!file) return;
        var reader = new FileReader();
        reader.onload = function () { runBundle(String(reader.result), file.name); };
        reader.readAsText(file, 'utf-8');
      });
      picker.click();
    });

    bar.appendChild(checkBtn);
    bar.appendChild(btn);
    document.body.appendChild(bar);
  }

  /*
   * The bulk path parses fetched pages instead of the live DOM, so these are
   * exposed for test/bulk-engine.test.js to drive them against real captures.
   */
  if (typeof window !== 'undefined') {
    window.GrcDraftInternals = {
      docFromResponse: docFromResponse,
      viewStateOf: viewStateOf,
      serializeDoc: serializeDoc,
      isRelocatedAtRuntime: isRelocatedAtRuntime,
      parseAssetRows: parseAssetRows,
      isLinkedInResponse: isLinkedInResponse,
      chooseAssetRows: chooseAssetRows,
      findingFault: findingFault,
      linkOnePass: linkOnePass,
      searchKey: searchKey,
      assetSearchCache: function () { return assetSearchCache; },
      shortcutWorks: function () { return shortcutWorks; },
      parseScopeOptions: parseScopeOptions,
      chooseScope: chooseScope,
      pickerStateFrom: pickerStateFrom,
      scopeNote: scopeNote,
      searchesOf: searchesOf,
      oneBySuffix: oneBySuffix,
      allocationIds: allocationIds,
      probesFor: probesFor,
      pickCandidate: pickCandidate,
      parseSuggestions: parseSuggestions,
      inspect: inspect,
      traffic: traffic,
      sameOrigin: sameOrigin,
      verifySaved: verifySaved,
      fetchedPayload: fetchedPayload,
      issueIdFrom: issueIdFrom,
      mappingCsv: mappingCsv,
      rowsForPrefix: rowsForPrefix,
      actionOf: actionOf,
      body: body,
      enc: enc,
    };
  }

  addButton();
  // The app re-renders large parts of the page over ajax.
  var mo = new MutationObserver(function () { addButton(); });
  mo.observe(document.documentElement, { childList: true, subtree: true });

  /*
   * A queue survives the page loads that creating the next issue causes, so
   * the panel picks up where it left off on the next blank form.
   */
  if (onEditPage() && loadQueue()) {
    try {
      offerQueued();
    } catch (e) {
      /* never let a stale queue break the page */
    }
  }
})();

