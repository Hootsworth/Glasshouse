import { DISCLOSURE_RANK, type DisclosurePolicy, type EffectivePolicy, type PolicyAtLayer } from "./types.ts";

const LAYER_ORDER = ["organization", "project", "asset", "task"] as const;

/** Resolve inherited policy conservatively: disclosure ceilings only decrease. */
export function resolvePolicy(layers: readonly PolicyAtLayer[]): EffectivePolicy {
  if (layers.length === 0 || layers[0]?.layer !== "organization") {
    throw new Error("An organization policy is required");
  }

  let previousRank = -1;
  for (const layer of layers) {
    const rank = LAYER_ORDER.indexOf(layer.layer);
    if (rank <= previousRank) throw new Error("Policy layers must be unique and ordered");
    previousRank = rank;
  }

  const initial = layers[0]!.policy;
  let maxDisclosure = initial.maxDisclosure;
  let allowedCategories = new Set(initial.allowedCategories);
  const prohibitedCategories = new Set(initial.prohibitedCategories);
  let allowedProviders = new Set(initial.allowedProviders);
  let requireHumanApproval = initial.requireHumanApproval;

  for (const { policy } of layers.slice(1)) {
    if (DISCLOSURE_RANK[policy.maxDisclosure] < DISCLOSURE_RANK[maxDisclosure]) {
      maxDisclosure = policy.maxDisclosure;
    }
    allowedCategories = intersect(allowedCategories, new Set(policy.allowedCategories));
    for (const category of policy.prohibitedCategories) prohibitedCategories.add(category);
    allowedProviders = intersect(allowedProviders, new Set(policy.allowedProviders));
    requireHumanApproval ||= policy.requireHumanApproval;
  }

  for (const category of prohibitedCategories) allowedCategories.delete(category);

  return {
    maxDisclosure,
    allowedCategories: [...allowedCategories].sort(),
    prohibitedCategories: [...prohibitedCategories].sort(),
    allowedProviders: [...allowedProviders].sort(),
    requireHumanApproval,
    evaluatedLayers: layers.map(({ layer }) => layer),
  };
}

export function isDisclosureAllowed(requested: DisclosurePolicy["maxDisclosure"], policy: DisclosurePolicy): boolean {
  return DISCLOSURE_RANK[requested] <= DISCLOSURE_RANK[policy.maxDisclosure];
}

function intersect<T>(left: Set<T>, right: Set<T>): Set<T> {
  return new Set([...left].filter((value) => right.has(value)));
}
