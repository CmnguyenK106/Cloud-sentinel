import { z } from "zod";

export const ThreatCategorySchema = z.enum([
  "BRUTE_FORCE",
  "PROBE_SCAN",
  "AUTH_FAILURE",
  "BENIGN",
]);

export const SeveritySchema = z.enum(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);

export const IoCSchema = z
  .object({
    source_ip: z.string().min(1).max(128),
    target_account: z.string().max(256),
    queried_path: z.string().max(2048),
  })
  .strict();

export const TriageEvaluationSchema = z
  .object({
    threat_category: ThreatCategorySchema,
    severity: SeveritySchema,
    summary: z.string().min(1).max(2_000),
    iocs: z.array(IoCSchema).max(100),
    recommended_mitigation: z.array(z.string().min(1).max(1_000)).max(20),
  })
  .strict();

export type ThreatCategory = z.infer<typeof ThreatCategorySchema>;
export type Severity = z.infer<typeof SeveritySchema>;
export type IoCItem = z.infer<typeof IoCSchema>;
export type TriageEvaluation = z.infer<typeof TriageEvaluationSchema>;

export interface IncidentRecord extends TriageEvaluation {
  id: number;
  timestamp: string;
  window_hash: string;
  latency_ms: number;
  raw_sanitized_logs: string;
}

const { $schema: _schema, ...jsonSchema } = z.toJSONSchema(
  TriageEvaluationSchema,
);

export const VLLM_JSON_SCHEMA = {
  ...jsonSchema,
  additionalProperties: false,
} as Record<string, unknown>;
