import assert from "node:assert/strict";
import test from "node:test";
import { getSupportedThinkingLevels } from "@earendil-works/pi-ai";

import { DEFAULT_ACI_CLOUD_CONFIG, validateAciCloudConfig } from "../core/src/config.ts";
import { streamWithAciTransport } from "../core/src/inference-stream.ts";
import {
  deriveThinkingLevelMap,
  fallbackModels,
  inferThinkingFormat,
  mapAciServerModel,
} from "../core/src/models.ts";
import { THINKING_FORMAT_VALUES } from "../core/src/settings-ui.ts";

function makeConfig(modelsPatch = {}) {
  return {
    ...DEFAULT_ACI_CLOUD_CONFIG,
    baseUrl: "https://stub-gateway.example/v1",
    models: {
      ...DEFAULT_ACI_CLOUD_CONFIG.models,
      ...modelsPatch,
    },
  };
}

test("supportsDeveloperRole defaults to false across mapped and fallback models", () => {
  const config = makeConfig();
  for (const id of [
    "z-ai/glm-5.3",
    "z-ai/glm-5.3-flash",
    "phala/glm-5.3-uncensored",
    "deepseek/deepseek-v4.1-flash-1214",
    "qwen/qwen4-35b-a3b",
    "moonshotai/kimi-k3.1-pro",
    "google/gemma-4-31b-it",
    "openai/gpt-oss-120b",
  ]) {
    const mapped = mapAciServerModel(
      { id, is_tee: true, supported_features: ["reasoning", "tools"], supported_parameters: ["max_tokens", "reasoning"] },
      config,
    );
    assert.ok(mapped && "compat" in mapped, `expected chat model for ${id}`);
    assert.equal(mapped.compat.supportsDeveloperRole, false, `${id} should use role: "system"`);
  }

  for (const fallback of fallbackModels(config)) {
    assert.ok("compat" in fallback);
    assert.equal(fallback.compat.supportsDeveloperRole, false, `fallback ${fallback.id} should use role: "system"`);
  }
});

test("model compat override can opt back into supportsDeveloperRole: true", () => {
  const config = makeConfig({
    overrides: {
      "z-ai/glm-5.3": { supportsDeveloperRole: true },
    },
  });
  const mapped = mapAciServerModel(
    { id: "z-ai/glm-5.3", is_tee: true, supported_features: ["reasoning"], supported_parameters: ["max_tokens", "reasoning"] },
    config,
  );
  assert.ok(mapped && "compat" in mapped);
  assert.equal(mapped.compat.supportsDeveloperRole, true);
});

test("catalog-driven mapping uses canonical openrouter reasoning format and derives thinkingLevelMap", () => {
  const config = makeConfig();

  // Mandatory reasoning with low/high/max (z-ai/glm-5.3, moonshotai/kimi-k3.1-pro).
  const glm = mapAciServerModel(
    {
      id: "z-ai/glm-5.3",
      is_tee: true,
      supported_features: ["json_mode", "logprobs", "reasoning", "structured_outputs", "tools"],
      supported_parameters: ["max_completion_tokens", "max_tokens", "reasoning", "reasoning_effort", "tools"],
      reasoning: { mandatory: true, supported_efforts: ["max", "high", "low"], supports_max_tokens: true },
    },
    config,
  );
  assert.ok(glm && "compat" in glm);
  assert.equal(glm.reasoning, true);
  assert.equal(glm.compat.thinkingFormat, "openrouter");
  assert.equal(glm.compat.maxTokensField, "max_tokens");
  assert.deepEqual(glm.thinkingLevelMap, {
    off: null,
    minimal: null,
    low: "low",
    medium: null,
    high: "high",
    xhigh: null,
    max: "max",
  });
  assert.deepEqual(
    getSupportedThinkingLevels({ ...glm, provider: "phala", baseUrl: config.baseUrl, api: "openai-completions" }),
    ["low", "high", "max"],
  );

  // z-ai/glm-5.3-flash lists "reasoning" without "reasoning_effort".
  const glmFlash = mapAciServerModel(
    {
      id: "z-ai/glm-5.3-flash",
      is_tee: true,
      supported_features: ["json_mode", "reasoning", "structured_outputs", "tools"],
      supported_parameters: ["max_completion_tokens", "max_tokens", "reasoning", "tools"],
      reasoning: { mandatory: true, supported_efforts: ["max", "high", "low"] },
    },
    config,
  );
  assert.ok(glmFlash && "compat" in glmFlash);
  assert.equal(glmFlash.reasoning, true);
  assert.equal(glmFlash.compat.thinkingFormat, "openrouter");
  assert.deepEqual(glmFlash.thinkingLevelMap?.max, "max");
  assert.equal(glmFlash.thinkingLevelMap?.off, null);

  // Optional reasoning with none/low/high/xhigh (qwen/qwen4-35b-a3b).
  const qwen4 = mapAciServerModel(
    {
      id: "qwen/qwen4-35b-a3b",
      is_tee: true,
      supported_features: ["reasoning", "tools"],
      supported_parameters: ["max_tokens", "reasoning", "reasoning_effort", "tools"],
      reasoning: { mandatory: false, supported_efforts: ["xhigh", "high", "low", "none"], default_enabled: true },
    },
    config,
  );
  assert.ok(qwen4 && "compat" in qwen4);
  assert.equal(qwen4.compat.thinkingFormat, "openrouter");
  assert.deepEqual(qwen4.thinkingLevelMap, {
    off: "none",
    minimal: null,
    low: "low",
    medium: null,
    high: "high",
    xhigh: "xhigh",
    max: null,
  });
  assert.deepEqual(
    getSupportedThinkingLevels({ ...qwen4, provider: "phala", baseUrl: config.baseUrl, api: "openai-completions" }),
    ["off", "low", "high", "xhigh"],
  );

  // Optional reasoning without explicit supported_efforts (qwen/qwen3.6-27b, google/gemma-4-31b-it).
  const gemma = mapAciServerModel(
    {
      id: "google/gemma-4-31b-it",
      is_tee: true,
      supported_features: ["json_mode", "reasoning", "structured_outputs", "tools"],
      supported_parameters: ["max_tokens", "reasoning", "tools"],
      reasoning: { mandatory: false, default_enabled: false },
    },
    config,
  );
  assert.ok(gemma && "compat" in gemma);
  assert.equal(gemma.reasoning, true);
  assert.equal(gemma.compat.thinkingFormat, "openrouter");
  assert.deepEqual(gemma.thinkingLevelMap, { off: "none" });

  // Fallback to supported_reasoning_levels when reasoning.supported_efforts is absent.
  assert.deepEqual(
    deriveThinkingLevelMap({
      supported_reasoning_levels: [{ effort: "low" }, { effort: "high" }, { effort: "none" }],
    }),
    {
      off: "none",
      minimal: null,
      low: "low",
      medium: null,
      high: "high",
      xhigh: null,
      max: null,
    },
  );
});

test("non-reasoning catalog entries, bare-catalog fallbacks, and level-map override precedence", () => {
  const config = makeConfig();

  const glmOcr = mapAciServerModel(
    {
      id: "z-ai/glm-ocr",
      is_tee: true,
      supported_features: ["json_mode", "structured_outputs"],
      supported_parameters: ["max_tokens", "temperature"],
    },
    config,
  );
  assert.ok(glmOcr && "reasoning" in glmOcr);
  assert.equal(glmOcr.reasoning, false);
  assert.equal("thinkingLevelMap" in glmOcr, false);

  const paddleOcr = mapAciServerModel(
    {
      id: "paddlepaddle/paddleocr-vl-1.6",
      is_tee: true,
      supported_features: [],
      supported_parameters: ["max_tokens", "temperature"],
    },
    config,
  );
  assert.ok(paddleOcr && "reasoning" in paddleOcr);
  assert.equal(paddleOcr.reasoning, false);

  // Bare catalog entries without capability metadata fall back to inferThinkingFormat + builtin overrides.
  assert.deepEqual(inferThinkingFormat("qwen/qwen3.8-27b"), {
    reasoning: true,
    format: "qwen",
    maxTokensField: "max_tokens",
    supportsReasoningEffort: false,
  });
  assert.deepEqual(inferThinkingFormat("openai/gpt-oss-120b"), {
    reasoning: true,
    format: "openai",
    maxTokensField: "max_completion_tokens",
    supportsReasoningEffort: true,
  });

  const bareGptOss = mapAciServerModel({ id: "openai/gpt-oss-120b", is_tee: true }, config);
  assert.ok(bareGptOss && "compat" in bareGptOss);
  assert.equal(bareGptOss.compat.thinkingFormat, "openai");
  assert.equal(bareGptOss.compat.maxTokensField, "max_completion_tokens");
  assert.deepEqual(bareGptOss.thinkingLevelMap, { off: null, minimal: "low", xhigh: "high", max: "high" });

  // Catalog reasoning metadata overrides builtin table, while user overrides patch on top key-by-key.
  const patchedGlm = mapAciServerModel(
    {
      id: "z-ai/glm-5.3",
      is_tee: true,
      supported_features: ["reasoning"],
      supported_parameters: ["max_tokens", "reasoning"],
      reasoning: { mandatory: true, supported_efforts: ["max", "high", "low"] },
    },
    makeConfig({
      overrides: {
        "z-ai/glm-5.3": { thinkingLevelMap: { max: "high" } },
      },
    }),
  );
  assert.ok(patchedGlm && "thinkingLevelMap" in patchedGlm);
  assert.equal(patchedGlm.thinkingLevelMap.off, null);
  assert.equal(patchedGlm.thinkingLevelMap.low, "low");
  assert.equal(patchedGlm.thinkingLevelMap.max, "high");
});

test("config validation and settings UI support openrouter, openai, qwen, and off thinkingFormat values", () => {
  assert.deepEqual(THINKING_FORMAT_VALUES, ["auto", "openrouter", "openai", "qwen", "off"]);

  for (const format of THINKING_FORMAT_VALUES) {
    const validated = validateAciCloudConfig(makeConfig({ thinkingFormat: format }));
    assert.equal(validated.models.thinkingFormat, format);
  }
  assert.throws(
    () => validateAciCloudConfig(makeConfig({ thinkingFormat: "invalid-format" })),
    /expected "auto" \| "openrouter" \| "openai" \| "qwen" \| "off"/,
  );

  const forcedOpenRouter = mapAciServerModel(
    { id: "custom/model", is_tee: true },
    makeConfig({ thinkingFormat: "openrouter" }),
  );
  assert.ok(forcedOpenRouter && "compat" in forcedOpenRouter);
  assert.equal(forcedOpenRouter.compat.thinkingFormat, "openrouter");
  assert.equal(forcedOpenRouter.reasoning, true);
});

async function capturePayload(serverModel, reasoningLevel = "high", modelsPatch = {}) {
  const mapped = mapAciServerModel(
    { is_tee: true, context_length: 1048576, max_output_length: 131072, ...serverModel },
    makeConfig(modelsPatch),
  );
  assert.ok(mapped && "compat" in mapped);
  let payload;
  const result = await streamWithAciTransport(
    { ...mapped, provider: "phala", baseUrl: "https://stub-gateway.example/v1", api: "openai-completions" },
    {
      messages: [
        { role: "system", content: "Follow instructions strictly.", timestamp: 0 },
        { role: "user", content: "Hello", timestamp: 1 },
      ],
    },
    { apiKey: "fixture-key", reasoning: reasoningLevel },
    async (_input, init) => {
      payload = JSON.parse(init.body);
      return Response.json({ error: { message: "fixture" } }, { status: 403 });
    },
  ).result();
  assert.match(result.errorMessage, /403.*fixture/);
  return payload;
}

test("wire payload for z-ai/glm-5.3 sends role:system, canonical reasoning:{effort}, unlocks max, and clamps off/medium", async () => {
  const glmEntry = {
    id: "z-ai/glm-5.3",
    supported_features: ["reasoning", "tools"],
    supported_parameters: ["max_completion_tokens", "max_tokens", "reasoning", "reasoning_effort", "tools"],
    reasoning: { mandatory: true, supported_efforts: ["max", "high", "low"] },
  };

  const maxPayload = await capturePayload(glmEntry, "max");
  assert.equal(maxPayload.messages[0].role, "system");
  assert.deepEqual(maxPayload.reasoning, { effort: "max" });
  assert.equal(maxPayload.thinking, undefined);
  assert.equal(maxPayload.reasoning_effort, undefined);
  assert.equal(maxPayload.enable_thinking, undefined);

  // Mandatory model clamps "off" -> "low" and "medium" -> "high".
  const offClamped = await capturePayload(glmEntry, "off");
  assert.deepEqual(offClamped.reasoning, { effort: "low" });
  const mediumClamped = await capturePayload(glmEntry, "medium");
  assert.deepEqual(mediumClamped.reasoning, { effort: "high" });

  // Explicit override still switches the wire role to "developer".
  const optedIn = await capturePayload(glmEntry, "high", {
    overrides: { "z-ai/glm-5.3": { supportsDeveloperRole: true } },
  });
  assert.equal(optedIn.messages[0].role, "developer");
});

test("wire payload for optional-reasoning models (DeepSeek V4.1, Qwen4, Qwen3.6) sends reasoning:{effort} including none when off", async () => {
  const dsEntry = {
    id: "deepseek/deepseek-v4.1-flash-1214",
    supported_features: ["reasoning", "tools"],
    supported_parameters: ["max_tokens", "reasoning", "reasoning_effort", "tools"],
    reasoning: { mandatory: false, supported_efforts: ["max", "high", "low", "none"], default_enabled: true },
  };
  assert.deepEqual((await capturePayload(dsEntry, "max")).reasoning, { effort: "max" });
  assert.deepEqual((await capturePayload(dsEntry, "off")).reasoning, { effort: "none" });

  const qwen4Entry = {
    id: "qwen/qwen4-35b-a3b",
    supported_features: ["reasoning", "tools"],
    supported_parameters: ["max_tokens", "reasoning", "reasoning_effort", "tools"],
    reasoning: { mandatory: false, supported_efforts: ["xhigh", "high", "low", "none"], default_enabled: true },
  };
  const qwen4Xhigh = await capturePayload(qwen4Entry, "xhigh");
  assert.equal(qwen4Xhigh.messages[0].role, "system");
  assert.deepEqual(qwen4Xhigh.reasoning, { effort: "xhigh" });
  assert.equal(qwen4Xhigh.enable_thinking, undefined);
  assert.deepEqual((await capturePayload(qwen4Entry, "max")).reasoning, { effort: "xhigh" });
  assert.deepEqual((await capturePayload(qwen4Entry, "off")).reasoning, { effort: "none" });

  const qwen36Entry = {
    id: "qwen/qwen3.6-27b",
    supported_features: ["reasoning", "tools"],
    supported_parameters: ["max_tokens", "reasoning", "tools"],
    reasoning: { mandatory: false, default_enabled: true },
  };
  assert.deepEqual((await capturePayload(qwen36Entry, "high")).reasoning, { effort: "high" });
  assert.deepEqual((await capturePayload(qwen36Entry, "off")).reasoning, { effort: "none" });
});
