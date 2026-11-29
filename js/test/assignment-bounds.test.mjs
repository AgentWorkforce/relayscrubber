import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { loadScrubber } from '../index.js';

const read = path => readFileSync(new URL(path, import.meta.url));
const artifact = JSON.parse(read('../generated/artifact.json'));
const scrubber = await loadScrubber({
  bytes: new Uint8Array(read('../generated/relayscrubber_bg.wasm')),
  expectedManifest: artifact.manifest,
  expectedWasmSha256: artifact.files['relayscrubber_bg.wasm'],
});
const fixture = JSON.parse(read('../../eval/assignment_bound_cases.json'));

test('ordinary large assignment records match the native contract', () => {
  const padding = fixture.padding.repeat(fixture.repeats);
  const expected = padding + fixture.expected;
  const encoded = JSON.stringify({ text: expected });
  for (const tail of fixture.cases) {
    const input = padding + tail;
    assert.equal(scrubber.scrubText(input), expected);
    assert.equal(scrubber.scrubTextChecked(input), expected);
    assert.equal(scrubber.scrubLong(input), expected);
    const json = JSON.stringify({ text: input });
    assert.equal(scrubber.scrubJson(json).jsonText, encoded);
    const records = scrubber.scrubRecords(new TextEncoder().encode(json));
    assert.equal(records.recordCount, 1);
    assert.equal(new TextDecoder().decode(records.bytes), encoded + '\n');
  }
});

test('context boundary after assignment fails closed without a reversed range', () => {
  const { input, expected } = fixture.reversedRange;
  for (const text of [input, expected]) {
    assert.equal(scrubber.scrubText(text), expected);
    assert.equal(scrubber.scrubTextChecked(text), expected);
    assert.equal(scrubber.scrubLong(text), expected);
    const envelope = { type: 'custom_tool_call_output', text };
    const clean = { type: 'custom_tool_call_output', text: expected };
    assert.deepEqual(JSON.parse(scrubber.scrubJson(JSON.stringify(envelope)).jsonText), clean);
    const records = scrubber.scrubRecords(new TextEncoder().encode(JSON.stringify(envelope)));
    assert.equal(records.recordCount, 1);
    assert.deepEqual(JSON.parse(new TextDecoder().decode(records.bytes)), clean);
  }
});

test('flag-shaped public JSON value preserves structural siblings', () => {
  const input = fixture.publicFlagControl;
  assert.equal(scrubber.scrubText(input), input);
  assert.equal(scrubber.scrubTextChecked(input), input);
  assert.equal(scrubber.scrubLong(input), input);
  assert.equal(scrubber.scrubJson(input).jsonText, input);
  const records = scrubber.scrubRecords(new TextEncoder().encode(input));
  assert.equal(records.recordCount, 1);
  assert.equal(new TextDecoder().decode(records.bytes), `${input}\n`);
});
