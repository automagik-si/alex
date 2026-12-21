import { expect, test } from 'bun:test';
import { missingModelAccess, modelNotice } from '../src/lib/modelAccess';
test('only the model-specific daemon response indicates missing inference access', () => {
  expect(missingModelAccess(503, {code: 'unauthenticated', message: 'unauthenticated'})).toBe(true);
  expect(missingModelAccess(503, 'unauthenticated')).toBe(true);
  expect(missingModelAccess(401, 'unauthenticated')).toBe(false);
  expect(missingModelAccess(503, {code:'busy',message:'unauthenticated'})).toBe(false);
  expect(missingModelAccess(503, null)).toBe(false);
});
test('new and persisted access notices stay out of model history', () => {
  expect(modelNotice({modelAccessMissing:true})).toBe(true);
  expect(modelNotice({meta:['Orientação local','unauthenticated']})).toBe(true);
  expect(modelNotice({meta:['Alex','alex']})).toBe(false);
});

import { measuredUsage } from '../src/lib/modelAccess';
test('count only reported input and output from retained replies', () => {
  const telemetry = { promptTokens: 100, completionTokens: 25, estimated: false };
  expect(measuredUsage([
    {role:'user'}, {role:'alex'}, {role:'alex', telemetry}, {role:'alex', telemetry},
    {role:'alex', telemetry:{...telemetry, estimated:true}},
    {role:'alex', telemetry:{...telemetry, promptTokens:null}},
    {role:'alex', telemetry:{...telemetry, completionTokens:-1}},
  ])).toEqual({input:200, output:50, replies:2});
  expect(measuredUsage([]).replies).toBe(0);
});
