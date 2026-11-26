import {
  ProviderGatewayError,
  type AiProviderAdapter,
  type ProviderGenerateRequest,
  type ProviderGenerateResponse,
} from "../types.ts";
import {
  assertHttpsEndpoint,
  createRequestAbortSignal,
  isAbortOrTimeoutError,
  toNonNegativeInt,
} from "./openai.ts";

export interface AnthropicAdapterOptions {
  readonly endpoint?: string;
  readonly fetcher?: typeof fetch;
  readonly maxOutputTokens?: number;
  readonly apiVersion?: string;
}

interface AnthropicMessagesResponse {
  readonly id?: unknown;
  readonly model?: unknown;
  readonly content?: ReadonlyArray<{ readonly type?: unknown; readonly text?: unknown }>;
  readonly usage?: {
    readonly input_tokens?: unknown;
    readonly output_tokens?: unknown;
  };
}

const DEFAULT_ANTHROPIC_ENDPOINT = "https://api.anthropic.com/v1/messages";
const DEFAULT_ANTHROPIC_VERSION = "2023-06-01";

/** Anthropic Messages API adapter with timeout/abort handling and sanitized errors. */
export class AnthropicProviderAdapter implements AiProviderAdapter {
  readonly providerId = "anthropic" as const;
  private readonly endpoint: string;
  private readonly fetcher: typeof fetch;
  private readonly maxOutputTokens: number;
  private readonly apiVersion: string;

  constructor(options?: AnthropicAdapterOptions) {
    const endpoint = options?.endpoint ?? DEFAULT_ANTHROPIC_ENDPOINT;
    assertHttpsEndpoint(endpoint, "Anthropic endpoint");
    const maxOutputTokens = options?.maxOutputTokens ?? 1024;
    if (!Number.isInteger(maxOutputTokens) || maxOutputTokens < 1) {
      throw new ProviderGatewayError("invalid_configuration", "maxOutputTokens must be positive");
    }
    const apiVersion = options?.apiVersion ?? DEFAULT_ANTHROPIC_VERSION;
    if (apiVersion.trim().length === 0) {
      throw new ProviderGatewayError("invalid_configuration", "Anthropic apiVersion is required");
    }

    this.endpoint = endpoint;
    this.fetcher = options?.fetcher ?? fetch;
    this.maxOutputTokens = maxOutputTokens;
    this.apiVersion = apiVersion;
  }

  async generate(
    request: ProviderGenerateRequest,
    apiKey: string,
  ): Promise<ProviderGenerateResponse> {
    if (apiKey.trim().length === 0 || /\s/.test(apiKey)) {
      throw new ProviderGatewayError("credential_unavailable", "Provider credential is invalid");
    }

    const combinedSignal = createRequestAbortSignal(request.timeoutMs, request.signal);
    const systemPrompt = request.structuredOutput
      ? `${request.systemInstruction} Respond with valid JSON only.`
      : request.systemInstruction;

    const body = {
      model: request.modelId,
      max_tokens: request.maxOutputTokens ?? this.maxOutputTokens,
      system: systemPrompt,
      messages: [{ role: "user", content: request.prompt }],
    };

    let response: Response;
    try {
      response = await this.fetcher(this.endpoint, {
        method: "POST",
        headers: {
          "x-api-key": apiKey,
          "anthropic-version": this.apiVersion,
          "content-type": "application/json",
          "x-request-id": request.requestId,
        },
        body: JSON.stringify(body),
        signal: combinedSignal.signal,
      });
    } catch (error) {
      if (isAbortOrTimeoutError(error)) {
        throw new ProviderGatewayError("provider_timeout", "Anthropic request timed out", true);
      }
      throw new ProviderGatewayError("provider_unavailable", "Anthropic request failed", true);
    } finally {
      combinedSignal.cleanup();
    }

    if (!response.ok) {
      const retryable = response.status === 429 || response.status === 529 || response.status >= 500;
      const code = retryable ? "provider_unavailable" : "provider_rejected";
      throw new ProviderGatewayError(
        code,
        `Anthropic provider failed with status ${response.status}`,
        retryable,
      );
    }

    let parsed: AnthropicMessagesResponse;
    try {
      parsed = (await response.json()) as AnthropicMessagesResponse;
    } catch {
      throw new ProviderGatewayError(
        "invalid_provider_response",
        "Invalid Anthropic JSON response",
      );
    }

    const textParts: string[] = [];
    for (const block of parsed.content ?? []) {
      if (block.type === "text" && typeof block.text === "string" && block.text.length > 0) {
        textParts.push(block.text);
      }
    }
    const outputText = textParts.join("\n");
    if (outputText.length === 0) {
      throw new ProviderGatewayError(
        "invalid_provider_response",
        "Anthropic response lacked text content",
      );
    }

    const inputTokens = toNonNegativeInt(parsed.usage?.input_tokens);
    const outputTokens = toNonNegativeInt(parsed.usage?.output_tokens);

    return {
      providerId: this.providerId,
      modelId: typeof parsed.model === "string" && parsed.model.length > 0 ? parsed.model : request.modelId,
      outputText,
      usage: {
        inputTokens,
        outputTokens,
        totalTokens: inputTokens + outputTokens,
      },
      ...(typeof parsed.id === "string" && parsed.id.length > 0
        ? { providerRequestId: parsed.id }
        : {}),
    };
  }
}
