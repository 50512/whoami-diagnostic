import type { JsonViewElement } from "@50512/ui/json";
import type { IPGeolocation } from "./ip";
import type { Attributions } from "./meta";
import { fetchJSON } from "./lib/net";
import { hidePlaceholders, unhideAll } from "./lib/dom";

/** Respuesta del start de la prueba */
interface StartLeak {
  test_id: string;
  zone: string;
}

/** Estructura de filtraciones ECS */
interface ECSLeak {
  ecs_cidr: string;
  asn: number | null;
  asn_org: string | null;
  cidr: string | null;
  geolocation: IPGeolocation;
}

/** Estructura de información de los resolvers detectados por DNS leak */
interface ResolverInfo {
  asns: Array<number> | null;
  asns_org: Array<string> | null;
  ips: Array<string> | null;
  cidrs: Array<string> | null;
  ecs: Array<ECSLeak>;
}

/** Estructura de información de la API de DNS leak */
export interface DNSLeak {
  test_id: string;
  count: number;
  resolvers: Record<string, ResolverInfo>;
  attributions: Record<string, Attributions> | null;
}

/** Obtiene los datos de DNS Leak y los dibuja en pantalla */
export async function loadDNSLeak(
  signal: AbortSignal | null = null,
): Promise<DNSLeak | null> {
  const startResult = await fetchJSON<StartLeak>("/dns-leak/start", {
    method: "POST",
  });
  if (!startResult) {
    renderDNSStart(startResult);
    renderDNSLeak(null);
    return null;
  }
  const testID = startResult.test_id;
  const leakZone = startResult.zone;
  renderDNSStart(startResult);
  const data = await getDNSLeak(testID, leakZone, signal);
  renderDNSLeak(data);
  return data;
}

/**
 * Ejecuta las peticiones al TEST_ID en la zona de leak DNS y luego
 * consulta al endpoint del leak la información de los resolvers que
 * consultaron el TEST_ID
 */
export async function getDNSLeak(
  testID: string,
  leakZone: string,
  ctrlSignal: AbortSignal | null = null,
): Promise<DNSLeak | null> {
  let results: DNSLeak | null = null;
  const cacheIPs: Array<string> = [];
  let lastResults: DNSLeak | null = null;
  let secuencialVoids = 0;

  for (let j = 0; j < 10; j++) {
    for (let i = 0; i < 4; i++) {
      if (ctrlSignal?.aborted) return null;
      const url = `https://r${j}-${i}.${testID}.${leakZone}`;
      await fetch(url, {
        mode: "no-cors",
        signal: AbortSignal.any([
          AbortSignal.timeout(750),
          ...(ctrlSignal ? [ctrlSignal] : []),
        ]),
      }).catch(() => {});
    }

    const preResults = await fetchJSON<DNSLeak>(`/dns-leak/${testID}`, {
      signal: ctrlSignal,
    });

    if (!preResults) break;
    lastResults = preResults;
    const cacheSet = new Set(cacheIPs);
    const toAddIPs: Array<string> = [];

    Object.entries(preResults.resolvers).map(([_, value]) => {
      const resolverIPs = value.ips;
      if (!resolverIPs) return;

      toAddIPs.push(...resolverIPs.filter((ip) => !cacheSet.has(ip)));
    });

    // Suma al contador por cada ronda sin nuevas IPs y regresa a 0 con cualquier longitud en peticiones
    if (toAddIPs.length === 0) secuencialVoids++;
    else secuencialVoids = 0;
    cacheIPs.push(...toAddIPs);
    if (secuencialVoids >= 2) break;
  }
  // console.log(cacheIPs);
  results =
    (await fetchJSON<DNSLeak>(`/dns-leak/${testID}`, {
      signal: ctrlSignal,
    })) ?? lastResults;

  return results;
}

/**
 * Escribe la respuesta del DNS Leak Start en la vista RAW
 */
function renderDNSStart(start: StartLeak | null) {
  const dnsLeakElement = document.getElementById(
    "raw-leak-start",
  ) as JsonViewElement | null;
  if (dnsLeakElement) dnsLeakElement.data = start;
}

/**
 * Escribe las filtraciones DNS + ECS
 */
export function renderDNSLeak(leak: DNSLeak | null) {
  const dnsLeakElement = document.getElementById(
    "raw-dns-leak",
  ) as JsonViewElement | null;

  if (!leak)
    return document
      .querySelectorAll(".dns-info-block>.placeholder")
      .forEach((ele) => ele.replaceChildren("-"));
  if (dnsLeakElement) dnsLeakElement.data = leak;

  hidePlaceholders(".dns-info-block");
  unhideAll(".dns-info-block>.empty-line");

  document
    .querySelectorAll(".dns-info-block>.empty-line")
    .forEach((ele) => ele.replaceChildren(""));

  const ecsCache: Record<string, Array<ECSLeak>> = {};
  if (leak.count > 0) {
    Object.entries(leak.resolvers).map(([key, value]) => {
      const resolverLine = document.createElement("span");

      let asnOrgs: Array<string> | null = null;
      let partners: string | null = null;
      if (value.asns_org && value.asns_org.length > 0) asnOrgs = value.asns_org;

      if (asnOrgs) {
        asnOrgs = asnOrgs.filter((item) => item !== key);
        if (asnOrgs.length > 0) partners = `(${asnOrgs.join(", ")})`;
      }

      resolverLine.textContent = `${key} ${partners ?? ""}`;
      document
        .querySelector("#resolvers-block>.empty-line")
        ?.appendChild(resolverLine);

      if (value.ecs.length > 0) {
        ecsCache[key] = value.ecs;
      }
    });
  } else {
    document
      .querySelector("#resolvers-block>.empty-line")
      ?.replaceChildren("-");
  }

  const ecsCacheList = Object.entries(ecsCache);
  if (ecsCacheList.length <= 0)
    return document
      .querySelector("#ecs-block>.empty-line")
      ?.replaceChildren("-");
  ecsCacheList.forEach(([resolver, ecsList]) => {
    ecsList.forEach((ecs) => {
      const ecsLine = document.createElement("span");
      ecsLine.textContent = `${resolver}: ${ecs.ecs_cidr} - ${ecs.geolocation.country.name ?? "-"}/${ecs.geolocation.region ?? "-"}/${ecs.geolocation.city ?? "-"}`;

      document.querySelector("#ecs-block>.empty-line")?.appendChild(ecsLine);
    });
  });
}
