import { test } from 'node:test';
import assert from 'node:assert/strict';
import { read, parseExpr, parseType, typeOf, evaluate, makeCtx, toJson, structuralHash, genJson, rng, print, checkJson, mismatch, typeStr } from '../src/lang.mjs';
const E = (src) => parseExpr(read(src)[0]);
const run = (src, fuel) => toJson(evaluate(E(src), {}, makeCtx({ fuel })));
const T = (src) => typeStr(typeOf(E(src)));

test('evaluation basics', () => {
  assert.equal(run('(+ 1 (* 2 3))'), 7);
  assert.deepEqual(run('(map (fn ((x int)) (* x x)) (range 0 4))'), [0, 1, 4, 9]);
  assert.equal(run('(fold (fn ((a int) (x int)) (+ a x)) 0 (range 1 11))'), 55);
  assert.deepEqual(run('(record (a (let ((x 2)) (+ x 1))) (b (if (< 1 2) "y" "n")))'), { a: 3, b: 'y' });
  assert.equal(run('(html-escape "<a href=\\"x\\">")'), '&lt;a href=&quot;x&quot;&gt;');
});

test('type errors are explained', () => {
  assert.throws(() => T('(+ 1 "a")'), /\+ argument 2: expected int but got string/);
  assert.throws(() => T('(map (fn ((x string)) x) (list 1 2))'), /map: expected string but got int/);
  assert.throws(() => T('(get (record (a 1)) b)'), /has no field "b"/);
  assert.throws(() => T('(list)'), /empty list needs an element type/);
  assert.throws(() => T('(if 1 2 3)'), /if condition: expected bool/);
  assert.equal(T('(fn ((x int)) (list x))'), '(-> int (list int))');
  assert.equal(mismatch(parseType(read('(record (a int) (b string))')[0]), parseType(read('(record (a int))')[0])), 'missing field "b" (expected string)');
});

test('resource limits: fuel, huge ranges, integer overflow, division by zero', () => {
  assert.throws(() => run('(fold (fn ((a int) (x int)) (+ a x)) 0 (range 0 100000))', 1000), /out of fuel/);
  assert.throws(() => run('(range 0 100000000)'), /too large|out of fuel/);
  assert.throws(() => run('(* 9007199254740991 2)'), /overflow/);
  assert.throws(() => run('(/ 1 0)'), /division by zero/);
});

test('structural hashing identifies alpha-equivalent code and nothing else', () => {
  assert.equal(structuralHash(E('(fn ((x int)) (+ x 1))')), structuralHash(E('(fn ((y int)) (+ y 1))')));
  assert.equal(structuralHash(E('(let ((a 1)) (+ a a))')), structuralHash(E('(let ((b 1)) (+ b b))')));
  assert.notEqual(structuralHash(E('(fn ((x int)) (+ x 1))')), structuralHash(E('(fn ((x int)) (+ 1 x))')));
});

test('property: printing and re-reading preserves the AST', () => {
  for (const src of ['(fn ((x (list (record (a int))))) (map (fn ((r (record (a int)))) (get r a)) x))', '(let ((s "a\\"b")) (concat s "\\n"))', '(list-of string)', '(if true 1 2)']) {
    assert.deepEqual(E(print(E(src))), E(src));
  }
});

test('property: generated values always satisfy their type', () => {
  const r = rng(42);
  for (const ts of ['int', '(list string)', '(record (a (list (record (b bool)))) (c int))']) {
    const t = parseType(read(ts)[0]);
    for (let i = 0; i < 100; i++) assert.equal(checkJson(t, genJson(t, r)), null);
  }
});

test('fuzz: the reader and parser never crash with anything but SyntaxError/TypeError', () => {
  const r = rng(7), alphabet = '()[]"\\ ;\nabc+-*/0123456789fnletifrecordget';
  for (let i = 0; i < 2000; i++) {
    const src = Array.from({ length: Math.floor(r() * 40) }, () => alphabet[Math.floor(r() * alphabet.length)]).join('');
    try { const forms = read(src); for (const f of forms) typeOf(parseExpr(f)); }
    catch (e) { assert.ok(e instanceof SyntaxError || e.constructor.name === 'TypeErr', `${e.constructor.name}: ${e.message} for ${JSON.stringify(src)}`); }
  }
});
