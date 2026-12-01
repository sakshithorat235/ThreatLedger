import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { detectType, duration, middleTruncate, refang, shortHash, threatLabel, timeAgo } from './lib';

describe('refang', () => {
  it('undoes common defanging conventions', () => {
    expect(refang('hxxps://evil[.]example[.]com/login')).toBe('https://evil.example.com/login');
    expect(refang('hxxp://bad(.)example')).toBe('http://bad.example');
    expect(refang('203.0.113[.]9')).toBe('203.0.113.9');
    expect(refang('phish[@]example.com')).toBe('phish@example.com');
    expect(refang('user[at]example[dot]com')).toBe('user@example.com');
  });

  it('trims whitespace and leaves clean values untouched', () => {
    expect(refang('  evil.example  ')).toBe('evil.example');
    expect(refang('https://ok.example/a?b=c')).toBe('https://ok.example/a?b=c');
  });
});

describe('detectType', () => {
  it.each([
    ['198.51.100.23', 'ipv4'],
    ['2001:db8::1', 'ipv6'],
    ['evil.example.com', 'domain'],
    ['hxxps://evil[.]example/path', 'url'],
    ['ftp://files.example/x', 'url'],
    ['phish@example.com', 'email'],
    ['d41d8cd98f00b204e9800998ecf8427e', 'md5'],
    ['da39a3ee5e6b4b0d3255bfef95601890afd80709', 'sha1'],
    ['e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'sha256'],
    ['cve-2021-44228', 'cve'],
  ])('%s → %s', (input, type) => {
    expect(detectType(input)).toBe(type);
  });

  it.each(['', '   ', 'not an ioc', '999.1.1.1', 'localhost', '12:34'])('rejects %j', (input) => {
    expect(detectType(input)).toBeNull();
  });
});

describe('timeAgo', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-01T12:00:00Z'));
  });
  afterEach(() => vi.useRealTimers());

  it('formats relative times', () => {
    const now = Date.now();
    expect(timeAgo(null)).toBe('—');
    expect(timeAgo(now - 2_000)).toBe('just now');
    expect(timeAgo(now - 30_000)).toBe('30s ago');
    expect(timeAgo(now - 5 * 60_000)).toBe('5m ago');
    expect(timeAgo(now - 3 * 3_600_000)).toBe('3h ago');
    expect(timeAgo(now - 5 * 86_400_000)).toBe('5d ago');
  });
});

describe('string helpers', () => {
  it('middleTruncate keeps both ends', () => {
    expect(middleTruncate('short', 10)).toBe('short');
    const long = 'https://very-long-domain.example/path/to/a/really/long/resource';
    const out = middleTruncate(long, 21);
    expect(out).toHaveLength(21);
    expect(out.startsWith('https://ve')).toBe(true);
    expect(out.endsWith('/resource'.slice(-10))).toBe(true);
    expect(out).toContain('…');
  });

  it('shortHash and duration', () => {
    expect(shortHash('abcdef0123456789', 6)).toBe('abcdef…');
    expect(shortHash(null)).toBe('—');
    expect(duration(45_000)).toBe('45s');
    expect(duration(3 * 3_600_000 + 5 * 60_000)).toBe('3h 5m');
    expect(duration(2 * 86_400_000 + 3_600_000)).toBe('2d 1h');
  });

  it('threatLabel maps known categories', () => {
    expect(threatLabel('c2')).toBe('Command & control');
    expect(threatLabel('unknown-thing')).toBe('unknown-thing');
  });
});
