import { describe, expect, it } from "vitest";
import {
  TriageEvaluationSchema,
  VLLM_JSON_SCHEMA,
  type TriageEvaluation,
} from "../src/schema.js";

const validEvaluation: TriageEvaluation = {
  threat_category: "BRUTE_FORCE",
  severity: "HIGH",
  summary: "Repeated failed SSH logins from one source.",
  iocs: [
    {
      source_ip: "185.220.101.45",
      target_account: "root",
      queried_path: "/",
    },
  ],
  recommended_mitigation: ["Disable SSH password authentication."],
};

describe("TriageEvaluationSchema", () => {
  it("accepts a valid evaluation", () => {
    expect(TriageEvaluationSchema.parse(validEvaluation)).toEqual(
      validEvaluation,
    );
  });

  it("rejects an unknown threat category", () => {
    expect(() =>
      TriageEvaluationSchema.parse({
        ...validEvaluation,
        threat_category: "MALWARE",
      }),
    ).toThrow();
  });

  it("rejects an unknown severity", () => {
    expect(() =>
      TriageEvaluationSchema.parse({
        ...validEvaluation,
        severity: "SEVERE",
      }),
    ).toThrow();
  });

  it("rejects extra fields", () => {
    expect(() =>
      TriageEvaluationSchema.parse({
        ...validEvaluation,
        confidence: 0.9,
      }),
    ).toThrow();
  });

  it("accepts empty account and path values", () => {
    const parsed = TriageEvaluationSchema.parse({
      ...validEvaluation,
      iocs: [
        {
          source_ip: "185.220.101.45",
          target_account: "",
          queried_path: "",
        },
      ],
    });

    expect(parsed.iocs[0]?.target_account).toBe("");
    expect(parsed.iocs[0]?.queried_path).toBe("");
  });

  it("rejects an invalid IoC", () => {
    expect(() =>
      TriageEvaluationSchema.parse({
        ...validEvaluation,
        iocs: [{ source_ip: "", target_account: "root", queried_path: "/" }],
      }),
    ).toThrow();
  });
});

describe("VLLM_JSON_SCHEMA", () => {
  it("is an object schema with strict properties", () => {
    expect(VLLM_JSON_SCHEMA.type).toBe("object");
    expect(VLLM_JSON_SCHEMA.additionalProperties).toBe(false);
    expect(VLLM_JSON_SCHEMA.required).toEqual(
      expect.arrayContaining([
        "threat_category",
        "severity",
        "summary",
        "iocs",
        "recommended_mitigation",
      ]),
    );
  });

  it("contains the threat category enum", () => {
    const properties = VLLM_JSON_SCHEMA.properties as Record<
      string,
      { enum?: string[] }
    >;

    expect(properties.threat_category?.enum).toEqual([
      "BRUTE_FORCE",
      "PROBE_SCAN",
      "AUTH_FAILURE",
      "BENIGN",
    ]);
  });
});
