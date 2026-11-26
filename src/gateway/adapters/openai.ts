import {
  ProviderGatewayError,
  type AiProviderAdapter,
  type ProviderGenerateRequest,
  type ProviderGenerateResponse,
} from "../types.ts";

export interface OpenAiAdapterOptions {
  readonly endpoint?: string;
  readonly fetcher?: typeof fetch;
  readonly maxOutputTokens?: number;
}

interface OpenAiChatResponse {
  readonly id?: unknown;
  readonly model?: unknown;
  readonly choices?: ReadonlyArray<{
    readonly message?: { readonly content?: unknown };
  }>;
  readonly usage?: {
    readonly prompt_tokens?: unknown;
    readonly completion_tokens?: unknown;
    readonly total_tokens?: unknown;
  };
}

const DEFAULT_OPENAI_ENDPOINT = "https://api.openai.com/v1/chat/completions";

/** OpenAI Chat Completions provider adapter with timeout/abort handling and sanitized errors. */
export class OpenAiProviderAdapter implements AiProviderAdapter {
  readonly providerId = "openai" as const;
  private readonly endpoint: string;
  private readonly fetcher: typeof fetch;
  private readonly maxOutputTokens: number;

  constructor(options?: OpenAiAdapterOptions) {
    const endpoint = options?.endpoint ?? DEFAULT_OPENAI_ENDPOINT;
    assertHttpsEndpoint(endpoint, "OpenAI endpoint");
    const maxOutputTokens = options?.maxOutputTokens ?? 1024;
    if (!Number.isInteger(maxOutputTokens) || maxOutputTokens < 1) {
      throw new ProviderGatewayError("invalid_configuration", "maxOutputTokens must be positive");
    }

    this.endpoint = endpoint;
    this.fetcher = options?.fetcher ?? fetch;
    this.maxOutputTokens = maxOutputTokens;
  }

  async generate(
    request: ProviderGenerateRequest,
    apiKey: string,
  ): Promise<ProviderGenerateResponse> {
    if (apiKey.trim().length === 0 || /\s/.test(apiKey)) {
      throw new ProviderGatewayError("credential_unavailable", "Provider credential is invalid");
    }

    const combinedSignal = createRequestAbortSignal(request.timeoutMs, request.signal);
    const body = {
      model: request.modelId,
      messages: [
        { role: "system", content: request.systemInstruction },
        { role: "user", content: request.prompt },
      ],
      max_tokens: request.maxOutputTokens ?? this.maxOutputTokens,
      ...(request.structuredOutput ? { response_format: { type: "json_object" } } : {}),
    };

    let response: Response;
    try {
      response = await this.fetcher(this.endpoint, {
        method: "POST",
        headers: {
          authorization: `Bearer ${apiKey}`,
          "content-type": "application/json",
          "x-client-request-id": request.requestId,
        },
        body: JSON.stringify(body),
        signal: combinedSignal.signal,
      });
    } catch (error) {
      if (isAbortOrTimeoutError(error)) {
        throw new ProviderGatewayError("provider_timeout", "OpenAI request timed out", true);
      }
      throw new ProviderGatewayError("provider_unavailable", "OpenAI request failed", true);
    } finally {
      combinedSignal.cleanup();
    }

    if (!response.ok) {
      const retryable = response.status === 429 || response.status >= 500;
      const code = retryable ? "provider_unavailable" : "provider_rejected";
      // Never include remote response bodies or credentials in exception messages.
      throw new ProviderGatewayError(
        code,
        `OpenAI provider failed with status ${response.status}`,
        retryable,
      );
    }

    let parsed: OpenAiChatResponse;
    try {
      parsed = (await response.json()) as OpenAiChatResponse;
    } catch {
      throw new ProviderGatewayError("invalid_provider_response", "Invalid OpenAI JSON response");
    }

    const content = parsed.choices?.[0]?.message?.content;
    if (typeof content !== "string" || content.length === 0) {
      throw new ProviderGatewayError("invalid_provider_response", "OpenAI response lacked output text");
    }

    const inputTokens = toNonNegativeInt(parsed.usage?.prompt_tokens);
    const outputTokens = toNonNegativeInt(parsed.usage?.completion_tokens);
    const totalTokens =
      toNonNegativeInt(parsed.usage?.total_tokens) || inputTokens + outputTokens;

    return {
      providerId: this.providerId,
      modelId: typeof parsed.model === "string" && parsed.model.length > 0 ? parsed.model : request.modelId,
      outputText: content,
      usage: { inputTokens, outputTokens, totalTokens },
      ...(typeof parsed.id === "string" && parsed.id.length > 0
        ? { providerRequestId: parsed.id }
        : {}),
    };
  }
}

export function assertHttpsEndpoint(raw: string, label: string): void {
  if (raw.trim().length === 0 || /\s/.test(raw)) {
    throw new ProviderGatewayError("invalid_configuration", `${label} must be a valid HTTPS URL`);
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new ProviderGatewayError("invalid_configuration", `${label} must be a valid HTTPS URL`);
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.username.length > 0 ||
    parsed.password.length > 0 ||
    parsed.search.length > 0 ||
    parsed.hash.length > 0
  ) {
    throw new ProviderGatewayError(
      "invalid_configuration",
      `${label} must use HTTPS without embedded credentials or query strings`,
    );
  }
}

export function createRequestAbortSignal(
  timeoutMs: number,
  callerSignal?: AbortSignal,
): { readonly signal: AbortSignal; readonly cleanup: () => void } {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(new DOMException("Timed out", "TimeoutError"));
  }, timeoutMs);

  const onCallerAbort = (): void => {
    controller.abort(callerSignal?.reason);
  };
  if (callerSignal) {
    if (callerSignal.aborted) {
      controller.abort(callerSignal.reason);
    } else {
      callerSignal.addEventListener("abort", onCallerAbort, { once: true });
    }
  }

  return {
    signal: controller.signal,
    cleanup: () => {
      clearTimeout(timer);
      if (callerSignal) {
        callerSignal.removeEventListener("abort", onCallerAbort);
      }
    },
  };
}

export function isAbortOrTimeoutError(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "name" in error &&
    ((error as { readonly name?: unknown }).name === "TimeoutError" ||
      (error as { readonly name?: unknown }).name === "AbortError")
  );
}

export function toNonNegativeInt(value: unknown): number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : 0;
}
