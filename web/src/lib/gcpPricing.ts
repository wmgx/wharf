import prices from "./gcp-prices.json" with { type: "json" };

export const priceDate = prices.date;
export const hours = 730;
export const month = (hourly: number) => hourly * hours;
export const dollars = (usd: number, digits = 2) => "$" + usd.toFixed(digits);

const cities: Record<string, string> = {
  "africa-south1": "约翰内斯堡", "asia-east1": "台湾", "asia-east2": "香港",
  "asia-northeast1": "东京", "asia-northeast2": "大阪", "asia-northeast3": "首尔",
  "asia-south1": "孟买", "asia-south2": "德里", "asia-southeast1": "新加坡",
  "asia-southeast2": "雅加达", "asia-southeast3": "曼谷", "asia-southeast4": "吉隆坡",
  "australia-southeast1": "悉尼", "australia-southeast2": "墨尔本",
  "europe-central2": "华沙", "europe-north1": "芬兰", "europe-north2": "斯德哥尔摩",
  "europe-southwest1": "马德里", "europe-west1": "比利时", "europe-west2": "伦敦",
  "europe-west3": "法兰克福", "europe-west4": "荷兰", "europe-west6": "苏黎世",
  "europe-west8": "米兰", "europe-west9": "巴黎", "europe-west10": "柏林", "europe-west12": "都灵",
  "me-central1": "多哈", "me-central2": "达曼", "me-west1": "特拉维夫",
  "northamerica-northeast1": "蒙特利尔", "northamerica-northeast2": "多伦多",
  "northamerica-south1": "墨西哥", "southamerica-east1": "圣保罗", "southamerica-west1": "圣地亚哥",
  "us-central1": "爱荷华", "us-east1": "南卡罗来纳", "us-east4": "北弗吉尼亚",
  "us-east5": "哥伦布", "us-east7": "阿拉巴马", "us-south1": "达拉斯",
  "us-west1": "俄勒冈", "us-west2": "洛杉矶", "us-west3": "盐湖城", "us-west4": "拉斯维加斯", "us-west8": "菲尼克斯",
};

const regions = new Map(Object.entries(prices.regions));
const machines = new Map(Object.entries(prices.machines));
export const priceRegions = [...regions.keys()].filter((r) => regions.get(r)?.rates.some((v) => v != null));
export const machineNames = [...machines.keys()];
export const regionOf = (zone: string) => zone.replace(/-[a-z]$/, "");
export const locationName = (zone: string) => cities[regionOf(zone)] ? `${cities[regionOf(zone)]} · ${zone}` : zone;
export const idlePrice = (zone: string) => regions.get(regionOf(zone))?.idle;

// 机型存 vCPU、内存 GiB 和单价列号。按需价不扣免费额度、折扣，也不计流量、税费。
export function quote(zone: string, machine: string) {
  const region = regions.get(regionOf(zone));
  const [cpu, memory, index] = machines.get(machine) ?? [];
  const rate = region?.rates[index];
  const vm = rate == null ? null : rate * cpu;
  const disk = region?.disk == null ? null : region.disk * 20;
  const ip = month(prices.ipv4);
  const total = vm == null || disk == null ? null : month(vm) + disk + ip;
  return { cpu, memory, vm, disk, ip, total };
}
