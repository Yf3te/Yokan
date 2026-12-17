// @ts-check

/**
 * @param {{ tested?: boolean; last_status?: number | null }[]} endpoints
 * @param {{ length: number } | undefined} filteredEndpoints
 */
export function summarizeSwaggerEndpoints(endpoints, filteredEndpoints = endpoints) {
  let tested = 0;
  let success = 0;
  let error = 0;

  for (const endpoint of endpoints) {
    if (endpoint?.tested) {
      tested += 1;
    }

    const status = Number(endpoint?.last_status || 0);
    if (status >= 200 && status < 300) {
      success += 1;
    } else if (status >= 400) {
      error += 1;
    }
  }

  return {
    total: endpoints.length,
    filtered: filteredEndpoints?.length ?? endpoints.length,
    tested,
    pending: Math.max(endpoints.length - tested, 0),
    success,
    error,
  };
}
