import assert from "node:assert/strict";
import test from "node:test";
import {
  createDefaultEvaluationDataset,
  createDefaultFirewallProbes,
} from "../src/evaluation/datasets.ts";
import {
  EVALUATION_LIMITATIONS,
  formatEvaluationReport,
  runEvaluationHarness,
} from "../src/evaluation/harness.ts";

test("evaluation harness measures raw exposure vs disclosure levels, cross-task isolation, and firewall blocking", async () => {
  const report = await runEvaluationHarness();

  assert.equal(report.rawBaseline.documentCount, 4);
  assert.ok(report.rawBaseline.sensitiveLiteralCount >= 7);
  assert.equal(report.rawBaseline.rawLiteralExposureRate, 1);

  const structural = report.byDisclosureLevel.find((row) => row.level === "structural");
  const abstracted = report.byDisclosureLevel.find((row) => row.level === "abstracted");
  const pseudonymized = report.byDisclosureLevel.find((row) => row.level === "pseudonymized");
  const selective = report.byDisclosureLevel.find((row) => row.level === "selective");

  assert.ok(structural);
  assert.ok(abstracted);
  assert.ok(pseudonymized);
  assert.ok(selective);

  assert.equal(structural.leakedLiteralCount, 0);
  assert.equal(abstracted.leakedLiteralCount, 0);
  assert.equal(pseudonymized.leakedLiteralCount, 0);
  assert.ok(structural.charReductionRatio > 0);

  assert.equal(report.crossTaskIsolation.crossTaskRestorationBlocked, true);
  assert.ok(
    report.crossTaskIsolation.crossTaskFindingCodes.includes("unknown_restoration_placeholder") ||
      report.crossTaskIsolation.crossTaskFindingCodes.includes("restoration_mapping_unavailable"),
  );

  assert.equal(report.firewallProbes.totalProbes, 5);
  assert.equal(report.firewallProbes.blockedOrQuarantinedCount, 5);
  assert.equal(report.firewallProbes.blockRate, 1);

  assert.equal(report.limitations.length, EVALUATION_LIMITATIONS.length);
  const formatted = formatEvaluationReport(report);
  assert.match(formatted, /Glasshouse Evaluation Report/);
  assert.match(formatted, /Limitations:/);
});

test("evaluation harness is reproducible across separate runs on default datasets", async () => {
  const docs = createDefaultEvaluationDataset();
  const probes = createDefaultFirewallProbes();
  const fixedNow = () => new Date("2026-11-25T15:30:00.000Z");

  const run1 = await runEvaluationHarness({ documents: docs, firewallProbes: probes, now: fixedNow });
  const run2 = await runEvaluationHarness({ documents: docs, firewallProbes: probes, now: fixedNow });

  assert.deepEqual(run1.rawBaseline, run2.rawBaseline);
  assert.deepEqual(run1.byDisclosureLevel, run2.byDisclosureLevel);
  assert.deepEqual(run1.firewallProbes, run2.firewallProbes);
});
