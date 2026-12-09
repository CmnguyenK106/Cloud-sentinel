import os from "node:os";

const DEFAULT_OCI_IMDS_URL = "http://169.254.169.254/opc/v2/instance/";
const DEFAULT_AWS_TOKEN_URL = "http://169.254.169.254/latest/api/token";
const DEFAULT_AWS_METADATA_URL = "http://169.254.169.254/latest/meta-data";
const DEFAULT_IMDS_TIMEOUT_MS = 800;

export type CloudProvider = "aws" | "oci" | "local";

export interface HostTelemetry {
  environment: string;
  cloud_provider?: CloudProvider;
  cpu_load_1m: number;
  ram_usage_percent: number;
  uptime_hours: number;
  oci_instance_id: string;
  oci_shape: string;
  oci_ad: string;
}

export interface TelemetryOptions {
  environment?: string;
  cloudProvider?: CloudProvider;
  imdsEnabled?: boolean;
  imdsUrl?: string;
  awsTokenUrl?: string;
  awsMetadataUrl?: string;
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

interface CloudMetadata {
  id: string;
  shape: string;
  ad: string;
}

function round(value: number, digits: number): number {
  return Number(value.toFixed(digits));
}

async function readOciMetadata(
  options: TelemetryOptions,
): Promise<CloudMetadata> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const timeout = options.imdsTimeoutMs ?? DEFAULT_IMDS_TIMEOUT_MS;
  const response = await fetchImpl(options.imdsUrl ?? DEFAULT_OCI_IMDS_URL, {
    headers: { Authorization: "Bearer Oracle" },
    signal: AbortSignal.timeout(timeout),
  });

  if (!response.ok) {
    throw new Error(`OCI IMDS HTTP ${response.status}`);
  }

  const data = (await response.json()) as OciInstanceResponse;
  return {
    id: data.id ? `...${data.id.slice(-12)}` : "",
    shape: data.shape ?? "",
    ad: data.availabilityDomain ?? "",
  };
}

async function readAwsMetadata(
  options: TelemetryOptions,
): Promise<CloudMetadata> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const timeout = options.imdsTimeoutMs ?? DEFAULT_IMDS_TIMEOUT_MS;
  const tokenUrl = options.awsTokenUrl ?? DEFAULT_AWS_TOKEN_URL;
  const metadataUrl = options.awsMetadataUrl ?? DEFAULT_AWS_METADATA_URL;

  const tokenResponse = await fetchImpl(tokenUrl, {
    method: "PUT",
    headers: {
      "X-aws-ec2-metadata-token-ttl-seconds": "21600",
    },
    signal: AbortSignal.timeout(timeout),
  });

  if (!tokenResponse.ok) {
    throw new Error(`AWS IMDS token HTTP ${tokenResponse.status}`);
  }

  const token = (await tokenResponse.text()).trim();

  const readValue = async (path: string): Promise<string> => {
    const response = await fetchImpl(`${metadataUrl}/${path}`, {
      headers: { "X-aws-ec2-metadata-token": token },
      signal: AbortSignal.timeout(timeout),
    });

    if (!response.ok) {
      throw new Error(`AWS IMDS ${path} HTTP ${response.status}`);
    }

    return (await response.text()).trim();
  };

  const [instanceId, instanceType, availabilityZone] = await Promise.all([
    readValue("instance-id"),
    readValue("instance-type"),
    readValue("placement/availability-zone"),
  ]);

  return {
    id: instanceId ? `...${instanceId.slice(-12)}` : "",
    shape: instanceType,
    ad: availabilityZone,
  };
}

export async function collectHostTelemetry(
  options: TelemetryOptions = {},
): Promise<HostTelemetry> {
  const totalMemory = os.totalmem();
  const freeMemory = os.freemem();
  const ramPercent =
    totalMemory > 0 ? ((totalMemory - freeMemory) / totalMemory) * 100 : 0;
  const cpuLoad = os.loadavg()[0] ?? 0;

  const provider: CloudProvider =
    options.cloudProvider ??
    (process.env.CLOUD_PROVIDER as CloudProvider | undefined) ??
    "oci";

  const fallbackId =
    options.ociInstanceId ?? process.env.OCI_INSTANCE_ID ?? "local-laptop-sim";
  const fallbackShape =
    options.ociShape ??
    process.env.OCI_SHAPE ??
    (provider === "aws" ? "t3.micro (Sim)" : "VM.Standard.A1.Flex (Sim)");
  const fallbackAd =
    options.ociAd ?? process.env.OCI_AD ?? "LOCAL-AD-1";

  let metadata: CloudMetadata = {
    id: fallbackId,
    shape: fallbackShape,
    ad: fallbackAd,
  };

  const imdsEnabled =
    options.imdsEnabled ?? process.env.IMDS_ENABLED !== "false";

  if (imdsEnabled && provider !== "local") {
    try {
      const remote =
        provider === "aws"
          ? await readAwsMetadata(options)
          : await readOciMetadata(options);

      metadata = {
        id: remote.id || fallbackId,
        shape: remote.shape || fallbackShape,
        ad: remote.ad || fallbackAd,
      };
    } catch {
      metadata = {
        id: fallbackId,
        shape: fallbackShape,
        ad: fallbackAd,
      };
    }
  }

  return {
    environment: options.environment ?? process.env.NODE_ENV ?? "development",
    cloud_provider: provider,
    cpu_load_1m: round(cpuLoad, 2),
    ram_usage_percent: round(ramPercent, 1),
    uptime_hours: round(os.uptime() / 3_600, 2),
    oci_instance_id: metadata.id,
    oci_shape: metadata.shape,
    oci_ad: metadata.ad,
  };
}
