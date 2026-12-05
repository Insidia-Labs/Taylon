app.get("/login", (req, res) => {
  res.redirect(req.query.next); // expect: js/open-redirect
});

function afterLogin() {
  window.location.href = new URLSearchParams(location.search).get("next"); // expect: js/open-redirect
  location.assign(document.referrer); // expect: js/open-redirect
}
