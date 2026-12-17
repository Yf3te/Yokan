export interface ProxyPoolGuardProxy {
  url?: string;
  enabled?: boolean;
  status?: string;
}

export interface ProxyPoolGuardConfig {
  enabled?: boolean;
  proxies?: ProxyPoolGuardProxy[];
}

export interface ProxyPoolReadiness {
  ready: boolean;
  title: string;
  message: string;
  total: number;
  enabled: number;
  nonDead: number;
}

const proxyPoolMessageSuffix = "系统不会自动切换直连；请关闭代理池全局开关，或添加并启用可用代理。";

export function evaluateProxyPoolReadiness(config?: ProxyPoolGuardConfig | null): ProxyPoolReadiness {
  const proxies = Array.isArray(config?.proxies) ? config!.proxies! : [];
  const enabledProxies = proxies.filter((item) => item?.enabled && String(item?.url || "").trim());
  const nonDeadProxies = enabledProxies.filter((item) => String(item?.status || "unknown").toLowerCase() !== "dead");

  if (!config?.enabled) {
    return {
      ready: true,
      title: "代理池全局未开启",
      message: "",
      total: proxies.length,
      enabled: enabledProxies.length,
      nonDead: nonDeadProxies.length,
    };
  }

  if (nonDeadProxies.length === 0) {
    return {
      ready: false,
      title: "代理池无可用代理",
      message: `代理池全局开关已开启，但当前没有可用代理。${proxyPoolMessageSuffix}`,
      total: proxies.length,
      enabled: enabledProxies.length,
      nonDead: nonDeadProxies.length,
    };
  }

  return {
    ready: true,
    title: "代理池已就绪",
    message: "",
    total: proxies.length,
    enabled: enabledProxies.length,
    nonDead: nonDeadProxies.length,
  };
}
