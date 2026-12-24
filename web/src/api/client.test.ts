import { describe, expect, it } from 'vitest'
import {
  formatBytes,
  safeExternalUrl,
  sanitizeCSVCell,
  sanitizeDownloadFilename,
  sanitizeExportField,
} from './client'

describe('formatBytes', () => {
  it('handles zero and negative values', () => {
    expect(formatBytes(0)).toBe('0 B')
    expect(formatBytes(-5)).toBe('0 B')
  })
  it('formats binary units with two decimals', () => {
    expect(formatBytes(1024)).toBe('1.00 KB')
    expect(formatBytes(1024 * 1024)).toBe('1.00 MB')
    expect(formatBytes(1536)).toBe('1.50 KB')
    expect(formatBytes(1024 ** 4)).toBe('1.00 TB')
  })
})

describe('safeExternalUrl', () => {
  it('accepts plain http/https urls', () => {
    expect(safeExternalUrl('https://example.com/path?q=1')).toBe('https://example.com/path?q=1')
    expect(safeExternalUrl(' http://example.com ')).toBe('http://example.com/')
  })
  it('rejects javascript:, data:, credentialed and malformed urls', () => {
    expect(safeExternalUrl('javascript:alert(1)')).toBeNull()
    expect(safeExternalUrl('data:text/html,<script>alert(1)</script>')).toBeNull()
    expect(safeExternalUrl('https://user:pass@example.com/')).toBeNull()
    expect(safeExternalUrl('not a url')).toBeNull()
    expect(safeExternalUrl('')).toBeNull()
    expect(safeExternalUrl(null)).toBeNull()
  })
})

describe('sanitizeExportField', () => {
  it('strips control chars, pipes and newlines', () => {
    expect(sanitizeExportField('a|b\nc\r\nd')).toBe('a b c d')
  })
  it('strips spreadsheet formula prefixes repeatedly', () => {
    expect(sanitizeExportField('=CMD|calc')).toBe('CMD calc')
    expect(sanitizeExportField(' +SUM(A1)')).toBe('SUM(A1)')
    expect(sanitizeExportField('@foo')).toBe('foo')
  })
  it('truncates to maxLen and handles nullish', () => {
    expect(sanitizeExportField(null)).toBe('')
    expect(sanitizeExportField('abcdef', 3)).toBe('abc')
  })
})

describe('sanitizeCSVCell', () => {
  it('quotes and escapes double quotes', () => {
    expect(sanitizeCSVCell('he said "hi"')).toBe('"he said ""hi"""')
  })
  it('neutralizes formula prefixes with a leading quote', () => {
    expect(sanitizeCSVCell('=1+1')).toBe("\"'=1+1\"")
    expect(sanitizeCSVCell('+cmd')).toBe("\"'+cmd\"")
  })
  it('returns empty quoted cell for nullish', () => {
    expect(sanitizeCSVCell(null)).toBe('""')
    expect(sanitizeCSVCell(undefined)).toBe('""')
  })
})

describe('sanitizeDownloadFilename', () => {
  it('replaces traversal and reserved characters', () => {
    expect(sanitizeDownloadFilename('../../etc/passwd')).toBe('_._etc_passwd')
    expect(sanitizeDownloadFilename('a<b>c:d"e|f?g*h.txt')).toBe('a_b_c_d_e_f_g_h.txt')
  })
  it('falls back when empty or missing', () => {
    expect(sanitizeDownloadFilename('')).toBe('export.txt')
    expect(sanitizeDownloadFilename(null)).toBe('export.txt')
    expect(sanitizeDownloadFilename('...', 'x.csv')).toBe('x.csv')
  })
})
