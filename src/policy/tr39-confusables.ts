/**
 * Unicode TR39 confusables whose skeleton is ".", "/", or "\\".
 * Source: https://www.unicode.org/Public/security/latest/confusables.txt
 * Date: 2026-08-06
 * Version: 18.0.0
 * Count: 43
 * No runtime fetch. Update this file and tr39-confusables.txt together.
 */

export const TR39_CONFUSABLES_DATE = '2026-08-06';
export const TR39_CONFUSABLES_VERSION = '18.0.0';

export const TR39_DOT_SLASH_CONFUSABLES: ReadonlyMap<string, string> = new Map([
  ['٠', '.'],
  ['۰', '.'],
  ['܁', '.'],
  ['܂', '.'],
  ['᜵', '/'],
  ['․', '.'],
  ['⁁', '/'],
  ['⁄', '/'],
  ['∕', '/'],
  ['∖', '\\'],
  ['╱', '/'],
  ['╲', '\\'],
  ['⟋', '/'],
  ['⟍', '\\'],
  ['⧵', '\\'],
  ['⧸', '/'],
  ['⧹', '\\'],
  ['Ⳇ', '/'],
  ['ⳇ', '/'],
  ['⼂', '\\'],
  ['⼃', '/'],
  ['〳', '/'],
  ['ノ', '/'],
  ['㇒', '/'],
  ['㇓', '/'],
  ['㇔', '\\'],
  ['丶', '\\'],
  ['丿', '/'],
  ['ꓸ', '.'],
  ['꘎', '.'],
  ['꯬', '.'],
  ['﹒', '.'],
  ['﹨', '\\'],
  ['．', '.'],
  ['／', '/'],
  ['＼', '\\'],
  ['ﾉ', '/'],
  ['𐩐', '.'],
  ['𝅭', '.'],
  ['𝈏', '\\'],
  ['𝈺', '/'],
  ['𝈻', '\\'],
  ['𞲮', '.'],
]);
