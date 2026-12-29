export function initDashboard(currentUser) {
  if (currentUser && currentUser.role === "admin") {
    fetch("/api/admin/users");
  }
  const el = document.getElementById("banner");
  if (el) {
    el.innerHTML = location.search;
  }
}

export async function checkout(itemId) {
  return fetch("/api/orders/checkout", {
    method: "POST",
    body: JSON.stringify({ itemId, unitPrice: 50, discountPercent: 10 }),
  });
}
