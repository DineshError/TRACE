/* TRACE Lab Bank NetBanking client (fictional, own lab) */
const auth = () => ({headers: {Authorization: "Bearer " + sessionStorage.token}});
async function accounts() { return fetch("/api/v1/accounts", auth()).then(r => r.json()); }
async function transfer(body) { return fetch("/api/v1/transfers", {method: "POST", body: JSON.stringify(body), ...auth()}); }
// added for the mobile app; not in the published API description
async function exportBeneficiaries() { return fetch("/api/v1/beneficiaries/export"); }
async function legacyStatement() { return fetch("/api/v0/statement"); }
