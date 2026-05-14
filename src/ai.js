export async function getAiAvailability() {
  const model = getLanguageModel();
  if (!model) {
    return {
      supported: false,
      available: false,
      status: "Built-in Prompt API not detected in this extension context."
    };
  }

  try {
    const availability = await model.availability({
      expectedInputs: [{ type: "text", languages: ["en", "es"] }],
      expectedOutputs: [{ type: "text", languages: ["en"] }]
    });
    return {
      supported: true,
      available: availability === "available",
      status: availability
    };
  } catch (error) {
    return {
      supported: true,
      available: false,
      status: `Error checking availability: ${error.message}`
    };
  }
}

export async function enrichAnalysisWithAi(report) {
  const model = getLanguageModel();
  if (!model) return null;

  const availability = await model.availability({
    expectedInputs: [{ type: "text", languages: ["en", "es"] }],
    expectedOutputs: [{ type: "text", languages: ["en"] }]
  });

  if (availability === "unavailable") {
    return null;
  }

  const session = await model.create({
    expectedInputs: [{ type: "text", languages: ["en", "es"] }],
    expectedOutputs: [{ type: "text", languages: ["en"] }],
    initialPrompts: [
      {
        role: "system",
        content: [
          "You are a defensive application security reviewer.",
          "Summarize the most important risks from the provided structured findings.",
          "Do not generate exploit payloads or attack steps.",
          "Respond strictly as JSON matching the given schema."
        ].join(" ")
      }
    ]
  });

  const schema = {
    type: "object",
    properties: {
      summary: { type: "string" },
      topRisks: {
        type: "array",
        maxItems: 4,
        items: { type: "string" }
      },
      nextSteps: {
        type: "array",
        maxItems: 4,
        items: { type: "string" }
      },
      prioritizedFindings: {
        type: "array",
        maxItems: 5,
        items: {
          type: "object",
          properties: {
            title: { type: "string" },
            priority: { type: "string", enum: ["high", "medium", "low"] },
            rationale: { type: "string" }
          },
          required: ["title", "priority", "rationale"],
          additionalProperties: false
        }
      },
      ambiguousInterpretations: {
        type: "array",
        maxItems: 5,
        items: {
          type: "object",
          properties: {
            source: { type: "string" },
            inference: { type: "string" },
            confidence: { type: "string", enum: ["high", "medium", "low"] }
          },
          required: ["source", "inference", "confidence"],
          additionalProperties: false
        }
      },
      tentativeEndpoints: {
        type: "array",
        maxItems: 5,
        items: {
          type: "object",
          properties: {
            source: { type: "string" },
            method: { type: "string" },
            url: { type: "string" },
            confidence: { type: "string", enum: ["high", "medium", "low"] },
            rationale: { type: "string" }
          },
          required: ["source", "method", "url", "confidence", "rationale"],
          additionalProperties: false
        }
      }
    },
    required: ["summary", "topRisks", "nextSteps", "prioritizedFindings", "ambiguousInterpretations", "tentativeEndpoints"],
    additionalProperties: false
  };

  const prompt = [
    [
      "Review this structured extension output and act as a defensive application security triage assistant.",
      "Your first job is to prioritize the most meaningful findings based on exploitability, exposure, authentication context, and defensive weakness.",
      "Your second job is to interpret ambiguous code snippets conservatively when the static parser could not fully resolve them.",
      "When you return ambiguous interpretations, preserve the original snippet source identifier as closely as possible.",
      "Only promote a tentative endpoint when the snippet strongly suggests an HTTP method and target shape.",
      "If the evidence is weak, leave tentativeEndpoints empty instead of guessing.",
      "Do not invent endpoints or claim certainty when evidence is weak.",
      "Do not generate exploit payloads or attack steps."
    ].join(" "),
    JSON.stringify(
      {
        page: report.page,
        overview: report.overview,
        endpoints: report.endpoints.slice(0, 15),
        xssFindings: report.xssFindings.slice(0, 20),
        ambiguousCode: (report.ambiguousCode || []).slice(0, 10)
      },
      null,
      2
    )
  ].join("\n\n");

  const raw = await session.prompt(prompt, {
    responseConstraint: schema
  });

  return JSON.parse(raw);
}

function getLanguageModel() {
  if (typeof LanguageModel !== "undefined") return LanguageModel;
  if (typeof self !== "undefined" && typeof self.LanguageModel !== "undefined") return self.LanguageModel;
  if (typeof window !== "undefined" && typeof window.LanguageModel !== "undefined") return window.LanguageModel;
  return null;
}
