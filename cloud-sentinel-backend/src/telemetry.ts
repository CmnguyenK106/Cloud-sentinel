import os from "node:os";

const DEFAULT_IMDS_URL = "http://169.254.169.254/opc/v2/instance/";
const DEFAULT_IMDS_TIMEOUT_MS = 800;

export interface HostTelemetry {
  environment: string;
  cpu_load_1m: number;
  ram_usage_percent: number;
  uptime_hours: number;
  oci_instance_id: string;
  oci_shape: string;
  oci_ad: string;
}

export interface TelemetryOptions {
  environment?: string;
  imdsEnabled?: boolean;
  imdsUrl?: string;
  imdsTimeoutMs?: number;
  fetchImpl?: typeof fetch;
  ociInstanceId?: string;
  ociShape?: string;
  ociAd?: string;
}

interface OciInstanceResponse {
  id?: string;
  shape?: string;
  availabilityDomain?: string;
}

function round(value: number, digits: number): number {
  return Number(value.toFixed(digits));
}

export async function collectHostTelemetry(
  options: TelemetryOptions = {},
): Promise<HostTelemetry> {
  const totalMemory = os.totalmem();
  const freeMemory = os.freemem();
  const ramPercent =
    totalMemory > 0 ? ((totalMemory - freeMemory) / totalMemory) * 100 : 0;
  const cpuLoad = os.loadavg()[0] ?? 0;

  const fallbackId =
    options.ociInstanceId ?? process.env.OCI_INSTANCE_ID ?? "local-laptop-sim";
  const fallbackShape =
    options.ociShape ??
    process.env.OCI_SHAPE ??
    "VM.Standard.A1.Flex (Sim)";
  const fallbackAd =
    options.ociAd ?? process.env.OCI_AD ?? "LOCAL-AD-1";

  let oci = {
    id: fallbackId,
    shape: fallbackShape,
    ad: fallbackAd,
  };

  const imdsEnabled =
    options.imdsEnabled ?? process.env.IMDS_ENABLED !== "false";

  if (imdsEnabled) {
    try {
      const fetchImpl = options.fetchImpl ?? fetch;
      const response = await fetchImpl(
        options.imdsUrl ?? DEFAULT_IMDS_URL,
        {
          headers: { Authorization: "Bearer Oracle" },
          signal: AbortSignal.timeout(
            options.imdsTimeoutMs ?? DEFAULT_IMDS_TIMEOUT_MS,
          ),
        },
      );

      if (response.ok) {
        const data = (await response.json()) as OciInstanceResponse;
        oci = {
          id: data.id ? `...${data.id.slice(-12)}` : fallbackId,
          shape: data.shape ?? fallbackShape,
          ad: data.availabilityDomain ?? fallbackAd,
        };
      }
    } catch {
      oci = {
        id: fallbackId,
        shape: fallbackShape,
        ad: fallbackAd,
      };
    }
  }

  return {
    environment: options.environment ?? process.env.NODE_ENV ?? "development",
    cpu_load_1m: round(cpuLoad, 2),
    ram_usage_percent: round(ramPercent, 1),
    uptime_hours: round(os.uptime() / 3_600, 2),
    oci_instance_id: oci.id,
    oci_shape: oci.shape,
    oci_ad: oci.ad,
  };
}
