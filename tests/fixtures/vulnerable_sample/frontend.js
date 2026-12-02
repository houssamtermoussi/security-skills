// Intentionally insecure front-end snippets for smoke tests
const params = new URLSearchParams(location.search);
document.getElementById("out").innerHTML = params.get("q");
document.write(params.get("msg"));

function User({ html }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

fetch(req.query.url).then((r) => r.text());

res.cookie("session", token, { httpOnly: false, secure: false });
app.use(cors({ origin: "*", credentials: true }));
