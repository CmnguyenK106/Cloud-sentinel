import { describe, expect, it, vi } from "vitest";
import { collectHostTelemetry } from "../src/telemetry.js";

describe("collectHostTelemetry", () => {
  it("uses local fallback values when IMDS is disabled", async () => {
    const fetchImpl = vi.fn();

    const telemetry = await collectHostTelemetry({
      environment: "test",
      imdsEnabled: false,
      fetchImpl: fetchImpl as unknown as typeof fetch,
      ociInstanceId: "local-1",
      ociShape: "local-shape",
      ociAd: "local-ad",
    });

    expect(fetchImpl).not.toHaveBeenCalled();
    expect(telemetry.environment).toBe("test");
    expect(telemetry.oci_instance_id).toBe("local-1");
    expect(telemetry.oci_shape).toBe("local-shape");
    expect(telemetry.oci_ad).toBe("local-ad");
    expect(telemetry.ram_usage_percent).toBeGreaterThanOrEqual(0);
    expect(telemetry.ram_usage_percent).toBeLessThanOrEqual(100);
    expect(telemetry.uptime_hours).toBeGreaterThanOrEqual(0);
  });

  it("reads OCI metadata and truncates the instance ID", async () => {
    const instanceId = "ocid1.instance.oc1..aaaaaaaaaaaabcdefghijkl";
    const fetchImpl = vi.fn(async () =>
      new Response(
        JSON.stringify({
          id: instanceId,
          shape: "VM.Standard.A1.Flex",
          availabilityDomain: "AD-1",
        }),
        {
          status: 200,
          headers: { "Content-Type": "application/json" },
        },
      ),
    );

    const telemetry = await collectHostTelemetry({
      environment: "production",
      imdsEnabled: true,
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });

    expect(fetchImpl).toHaveBeenCalledOnce();
    expect(telemetry.oci_instance_id).toBe(`...${instanceId.slice(-12)}`);
    expect(telemetry.oci_shape).toBe("VM.Standard.A1.Flex");
    expect(telemetry.oci_ad).toBe("AD-1");
  });

  it("reads AWS IMDSv2 metadata", async () => {
    const instanceId = "i-0123456789abcdef0";
    const fetchImpl = vi.fn(
      async (input: string | URL | Request, init?: RequestInit) => {
        const url = String(input);
        if (url.endsWith("/latest/api/token")) {
          expect(init?.method).toBe("PUT");
          expect(
            (init?.headers as Record<string, string>)[
              "X-aws-ec2-metadata-token-ttl-seconds"
            ],
          ).toBe("21600");
          return new Response("aws-token", { status: 200 });
        }

        const headers = init?.headers as Record<string, string>;
        expect(headers["X-aws-ec2-metadata-token"]).toBe("aws-token");

        if (url.endsWith("/instance-id")) {
          return new Response(instanceId, { status: 200 });
        }
        if (url.endsWith("/instance-type")) {
          return new Response("t3.micro", { status: 200 });
        }
        if (url.endsWith("/placement/availability-zone")) {
          return new Response("ap-southeast-1a", { status: 200 });
        }
        return new Response("not found", { status: 404 });
      },
    );

    const telemetry = await collectHostTelemetry({
      environment: "production",
      cloudProvider: "aws",
      imdsEnabled: true,
      fetchImpl: fetchImpl as unknown as typeof fetch,
      awsTokenUrl: "http://169.254.169.254/latest/api/token",
      awsMetadataUrl: "http://169.254.169.254/latest/meta-data",
    });

    expect(telemetry.cloud_provider).toBe("aws");
    expect(telemetry.oci_instance_id).toBe(`...${instanceId.slice(-12)}`);
    expect(telemetry.oci_shape).toBe("t3.micro");
    expect(telemetry.oci_ad).toBe("ap-southeast-1a");
  });

  it("uses fallback values when IMDS fails", async () => {
    const fetchImpl = vi.fn(async () => {
      throw new Error("network down");
    });

    const telemetry = await collectHostTelemetry({
      environment: "test",
      imdsEnabled: true,
      fetchImpl: fetchImpl as unknown as typeof fetch,
      ociInstanceId: "fallback-id",
      ociShape: "fallback-shape",
      ociAd: "fallback-ad",
    });

    expect(telemetry.oci_instance_id).toBe("fallback-id");
    expect(telemetry.oci_shape).toBe("fallback-shape");
    expect(telemetry.oci_ad).toBe("fallback-ad");
  });

  it("uses fallback values when IMDS returns an error", async () => {
    const fetchImpl = vi.fn(async () => new Response("no", { status: 500 }));

    const telemetry = await collectHostTelemetry({
      environment: "test",
      imdsEnabled: true,
      fetchImpl: fetchImpl as unknown as typeof fetch,
      ociInstanceId: "fallback-id",
      ociShape: "fallback-shape",
      ociAd: "fallback-ad",
    });

    expect(telemetry.oci_instance_id).toBe("fallback-id");
    expect(telemetry.oci_shape).toBe("fallback-shape");
    expect(telemetry.oci_ad).toBe("fallback-ad");
  });
});
