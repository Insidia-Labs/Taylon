app.get("/logout", (req, res) => {
  res.redirect("/login");
});

function goHome() {
  window.location.href = "/";
  location.assign("/dashboard");
}
