import http from "node:http";
import type { AddressInfo } from "node:net";

interface Product {
  id: string;
  name: string;
  price: number;
  category: string;
  image: string;
}

const PRODUCTS: Product[] = [
  { id: "p1", name: "Studio Wireless Headphones", price: 129, category: "Audio", image: "/img/headphones.svg" },
  { id: "p2", name: "Mechanical Keycap Set", price: 39, category: "Accessories", image: "/img/broken-keycaps.png" },
  { id: "p3", name: "USB-C Fast GaN Charger", price: 29, category: "Power", image: "/img/charger.svg" },
  { id: "p4", name: "Ergonomic Vertical Mouse", price: 45, category: "Accessories", image: "/img/mouse.svg" },
];

function svgCard(label: string, accent: string): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" width="320" height="180" viewBox="0 0 320 180">
    <rect width="320" height="180" rx="12" fill="#0f172a"/>
    <circle cx="160" cy="76" r="34" fill="${accent}" opacity="0.22"/>
    <circle cx="160" cy="76" r="18" fill="${accent}"/>
    <text x="160" y="142" fill="#e2e8f0" font-family="sans-serif" font-size="15" font-weight="600" text-anchor="middle">${label}</text>
  </svg>`;
}

const INDEX_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>NovaShop Demo Store — Bug Hunter Sandbox</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #f8fafc; color: #0f172a; }
    header { background: #0f172a; color: #fff; padding: 16px 28px; display: flex; align-items: center; justify-content: space-between; }
    header h1 { margin: 0; font-size: 20px; }
    .cart-pill { background: #2563eb; padding: 8px 14px; border-radius: 999px; font-weight: 600; font-size: 14px; }
    main { max-width: 1080px; margin: 24px auto; padding: 0 20px; }
    .toolbar { background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 16px; display: flex; flex-wrap: wrap; gap: 12px; align-items: center; margin-bottom: 24px; }
    .toolbar input, .toolbar select { padding: 10px 12px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 14px; }
    .toolbar button { background: #0f172a; color: #fff; border: none; padding: 10px 16px; border-radius: 8px; font-weight: 600; cursor: pointer; }
    .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(230px, 1fr)); gap: 18px; }
    .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; overflow: hidden; display: flex; flex-direction: column; }
    .card img { width: 100%; height: 150px; object-fit: cover; background: #e2e8f0; }
    .card-body { padding: 14px; flex: 1; display: flex; flex-direction: column; justify-content: space-between; gap: 10px; }
    .price { font-size: 18px; font-weight: 700; color: #2563eb; }
    .add-btn { width: 100%; background: #2563eb; color: #fff; border: none; padding: 10px; border-radius: 8px; font-weight: 600; cursor: pointer; }
    .empty { padding: 36px; text-align: center; background: #fff; border: 1px dashed #cbd5e1; border-radius: 12px; color: #64748b; }
    /* Deliberate responsive bug on narrow mobile screens (<480px) */
    @media (max-width: 480px) {
      .toolbar { min-width: 520px; }
    }
  </style>
</head>
<body>
  <header>
    <h1>NovaShop Demo Store</h1>
    <div style="display:flex;gap:12px;align-items:center;">
      <a href="/about" style="color:#cbd5e1;font-size:14px;text-decoration:none;">About</a>
      <a href="/logout" style="color:#94a3b8;font-size:13px;text-decoration:none;">Logout</a>
      <div class="cart-pill" id="cart-badge">Cart: <span id="cart-count">0</span></div>
    </div>
  </header>
  <main>
    <section class="toolbar">
      <input id="search-input" type="search" placeholder="Search products..." aria-label="Search products" />
      <select id="price-filter" aria-label="Filter by price">
        <option value="all">All Prices</option>
        <option value="50">Under $50</option>
        <option value="150">Under $150</option>
      </select>
      <button id="apply-filter-btn" type="button">Apply Filter</button>
    </section>
    <section id="product-grid" class="grid"></section>
  </main>

  <script>
    const grid = document.getElementById("product-grid");
    const priceSelect = document.getElementById("price-filter");
    const searchInput = document.getElementById("search-input");
    const applyBtn = document.getElementById("apply-filter-btn");
    const cartCountEl = document.getElementById("cart-count");
    let cartCount = 0;

    function renderProducts(items) {
      if (!items || items.length === 0) {
        grid.innerHTML = '<div class="empty">No products found.</div>';
        return;
      }
      grid.innerHTML = items.map(p => \`
        <article class="card">
          <img src="\${p.image}" alt="\${p.name}" />
          <div class="card-body">
            <div>
              <div style="font-size:12px;color:#64748b;margin-bottom:4px;">\${p.category}</div>
              <div style="font-weight:600;font-size:15px;">\${p.name}</div>
            </div>
            <div>
              <div class="price">$\${p.price}</div>
              <button class="add-btn" type="button" onclick="addToCart('\${p.id}')">Add to Cart</button>
            </div>
          </div>
        </article>
      \`).join("");
    }

    async function loadProducts() {
      const maxPrice = priceSelect.value;
      const q = encodeURIComponent(searchInput.value.trim());
      const clean = new URLSearchParams(window.location.search).get("clean") || "";
      const res = await fetch(\`/api/products?maxPrice=\${encodeURIComponent(maxPrice)}&q=\${q}&clean=\${encodeURIComponent(clean)}\`);
      const data = await res.json();
      // Deliberate frontend bug when backend returns 500 error JSON without .products
      if (!res.ok) {
        console.error("Failed to fetch filtered products:", res.status, data.error);
      }
      // Unhandled TypeError: Cannot read properties of undefined (reading 'map') when data.products is missing
      renderProducts(data.products.map(item => ({ ...item })));
    }

    async function addToCart(productId) {
      const res = await fetch("/api/cart", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ productId, qty: 1 })
      });
      if (!res.ok) {
        // Silent failure: logs console error and fails without user-visible error message
        console.error("Silent Add-to-Cart failure:", res.status);
        return;
      }
      cartCount += 1;
      cartCountEl.textContent = String(cartCount);
    }

    applyBtn.addEventListener("click", loadProducts);
    priceSelect.addEventListener("change", loadProducts);
    loadProducts();
  </script>
</body>
</html>`;

export interface DemoServerHandle {
  url: string;
  close: () => Promise<void>;
}

export async function startDemoStore(port = 0): Promise<DemoServerHandle> {
  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");

    if (reqUrl.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(INDEX_HTML);
      return;
    }

    if (reqUrl.pathname === "/favicon.ico") {
      res.writeHead(204);
      res.end();
      return;
    }

    if (reqUrl.pathname === "/img/headphones.svg") {
      res.writeHead(200, { "Content-Type": "image/svg+xml" });
      res.end(svgCard("Wireless Headphones", "#38bdf8"));
      return;
    }
    if (reqUrl.pathname === "/img/charger.svg") {
      res.writeHead(200, { "Content-Type": "image/svg+xml" });
      res.end(svgCard("GaN Fast Charger", "#34d399"));
      return;
    }
    if (reqUrl.pathname === "/img/mouse.svg") {
      res.writeHead(200, { "Content-Type": "image/svg+xml" });
      res.end(svgCard("Vertical Mouse", "#a78bfa"));
      return;
    }
    if (reqUrl.pathname === "/img/broken-keycaps.png") {
      // Deliberate broken asset (404) so passive layout check catches broken <img>
      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("Image not found");
      return;
    }

    if (reqUrl.pathname === "/api/products") {
      const maxPrice = reqUrl.searchParams.get("maxPrice") || "all";
      const q = (reqUrl.searchParams.get("q") || "").toLowerCase();
      const clean = reqUrl.searchParams.get("clean") === "1";

      // Deliberate injected bug: filtering by price "50" triggers HTTP 500
      if (maxPrice === "50") {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Database query error: column 'price_cents' does not exist" }));
        return;
      }

      const filtered = PRODUCTS.filter((p) => {
        const priceOk = maxPrice === "all" || p.price <= Number(maxPrice);
        const queryOk = !q || p.name.toLowerCase().includes(q);
        return priceOk && queryOk;
      }).map((p) => (clean && p.image.includes("broken") ? { ...p, image: "/img/charger.svg" } : p));

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ products: filtered }));
      return;
    }

    if (reqUrl.pathname === "/about") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end("<!doctype html><html><head><title>About NovaShop</title></head><body><h1>About NovaShop</h1><a href='/'>Back to Store</a></body></html>");
      return;
    }

    if (reqUrl.pathname === "/api/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, service: "novashop-demo" }));
      return;
    }

    if (reqUrl.pathname === "/api/cart" && req.method === "POST") {
      // Deliberate injected bug: Cart service returns 422 silently
      res.writeHead(422, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Inventory reservation token expired" }));
      return;
    }

    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end("Not Found");
  });

  await new Promise<void>((resolve) => {
    server.listen(port, "127.0.0.1", () => resolve());
  });

  const address = server.address() as AddressInfo;
  const url = `http://127.0.0.1:${address.port}`;

  return {
    url,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

// Allow standalone launch via `npm run demo:site`
if (process.argv[1] && process.argv[1].endsWith("demo-site.ts")) {
  const port = Number(process.env.DEMO_PORT || 4173);
  startDemoStore(port).then((handle) => {
    console.log(`NovaShop Demo Store running at ${handle.url}`);
  });
}
