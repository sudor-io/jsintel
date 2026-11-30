// Readable app code: the patterns jsintel should understand.
const API_BASE = "https://api.shop-example.com";
const VERSION = 2;
const ENDPOINTS = { users: "/users", orders: { list: "/orders", export: "/orders/export" } };

const api = axios.create({ baseURL: API_BASE + "/v" + VERSION });

export async function loadUser(id) {
  const res = await fetch(`${API_BASE}/v${VERSION}/users/${id}?expand=roles`, {
    method: "GET",
    headers: { Authorization: "Bearer " + token, "X-Tenant": tenant },
  });
  return res.json();
}

export function createOrder(sku, qty) {
  return api.post(ENDPOINTS.orders.list, { sku, qty, coupon: null }, { headers: { "X-Idempotency-Key": key } });
}

export function exportOrders(range) {
  return api.get(ENDPOINTS.orders.export, { params: { from: range.from, to: range.to, format: "csv" } });
}

axios({ url: "/internal/feature-flags", method: "put", data: { flag: "beta", enabled: true } });

$.ajax({ url: "/legacy/report.php", type: "POST", data: { reportId: 1, debug: 1 } });
$.get("/legacy/search.php", { q: term });

const xhr = new XMLHttpRequest();
xhr.open("DELETE", "/admin/users/" + userId);

const ws = new WebSocket("wss://realtime.shop-example.com/socket?token=" + t);
navigator.sendBeacon("/telemetry/collect", payload);

// Route table (string sweep should catch these)
const routes = [{ path: "/admin/debug" }, { path: "/settings/billing" }];

// Noise that must NOT be reported
const mime = "application/json";
const re = "/^\\d+$/";
const logo = "/static/img/logo.png";
const svgNs = "http://www.w3.org/2000/svg";
cache.get(userId);
const cfg = { apiKey: "AIzaSyD3x4mPl3K3yN0tR3alButL00ksR3al1234", password: "aaaaaaaaaaaaaaaaaaaa" };
//# sourceMappingURL=app.js.map
