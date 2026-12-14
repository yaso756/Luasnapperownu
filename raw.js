import { get, put } from "@vercel/blob";
import { randomBytes } from "node:crypto";
import { isUtf8 } from "node:buffer";

export default async function handler(req, res) {
  res.setHeader("Content-Type", "text/plain; charset=utf-8");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Content-Security-Policy", "default-src 'none'; sandbox");
  res.setHeader("Cache-Control", "no-store");
  const send = (code, body = "") => {
    res.statusCode = code;
    res.end(body);
  };
  if (!process.env.BLOB_STORE_ID && !process.env.BLOB_READ_WRITE_TOKEN)
    return send(503, "Connect a private Blob store and redeploy.");
  try {
    if (req.method === "POST") {
      if (req.headers["content-type"] !== "application/octet-stream")
        return send(415);
      const bytes = req.body;
      if (!Buffer.isBuffer(bytes) || bytes.length === 0) return send(400);
      if (bytes.length > 1048576) return send(413);
      if (!isUtf8(bytes) || bytes.includes(0) || !bytes.toString().trim())
        return send(400);
      const id = randomBytes(6).toString("base64url");
      await put(`raw/${id}.txt`, bytes, {
        access: "private",
        addRandomSuffix: false,
        contentType: "text/plain; charset=utf-8",
      });
      return send(201, id);
    }
    if (!["GET", "HEAD"].includes(req.method)) return send(405);
    const id = req.query.id;
    if (typeof id !== "string" || !/^[\w-]{8}$/.test(id))
      return send(404, "Not found");
    const file = await get(`raw/${id}.txt`, { access: "private" });
    if (!file?.stream) return send(404, "Not found");
    return send(
      200,
      Buffer.from(await new Response(file.stream).arrayBuffer()),
    );
  } catch (error) {
    console.error("Blob storage failure:", error.name, error.message);
    return send(502, "Storage unavailable");
  }
}
