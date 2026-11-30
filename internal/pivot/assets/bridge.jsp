<%--
  Minimal relay endpoint for a servlet container. The access token, header
  name and expiry are generated per deployment. Any mismatch returns 404.
--%>
<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ page import="java.io.*,java.net.*,java.util.*,java.util.Base64,javax.crypto.*,javax.crypto.spec.*" %>
<%!
    private static void notFound(javax.servlet.http.HttpServletResponse response) throws IOException {
        response.setStatus(404);
        response.setContentType("text/html;charset=UTF-8");
        response.getWriter().write("<!DOCTYPE html><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>");
    }

    private static String hmac(String token, String message) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(token.getBytes("UTF-8"), "HmacSHA256"));
        byte[] digest = mac.doFinal(message.getBytes("UTF-8"));
        StringBuilder out = new StringBuilder();
        for (byte b : digest) {
            out.append(String.format("%02x", b & 0xff));
        }
        return out.toString();
    }

    private static String readAll(InputStream input) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int n;
        while ((n = input.read(buffer)) > 0) {
            out.write(buffer, 0, n);
        }
        return out.toString("UTF-8");
    }

    private static String base64UrlDecode(String value) throws IOException {
        String normalized = value.replace('-', '+').replace('_', '/');
        while (normalized.length() % 4 != 0) {
            normalized += "=";
        }
        return new String(Base64.getDecoder().decode(normalized), "UTF-8");
    }
%>
<%
    final String token = "__BRIDGE_TOKEN__";
    final String headerName = "__BRIDGE_HEADER__";
    final long expiry = __BRIDGE_EXPIRY__;
    String value = request.getHeader(headerName);
    long now = System.currentTimeMillis() / 1000L;
    if (value == null || now > expiry) {
        notFound(response);
        return;
    }
    String[] parts = value.split("\\.");
    if (parts.length != 4) {
        notFound(response);
        return;
    }
    long exp;
    try {
        exp = Long.parseLong(parts[0]);
    } catch (NumberFormatException e) {
        notFound(response);
        return;
    }
    if (exp > expiry || exp < now) {
        notFound(response);
        return;
    }
    String message = parts[0] + "." + parts[1] + "." + parts[2];
    if (!hmac(token, message).equals(parts[3])) {
        notFound(response);
        return;
    }
    String action = parts[1];
    String target = base64UrlDecode(parts[2]);
    if (action.equals("ping")) {
        response.setContentType("text/plain");
        response.getWriter().write("ok");
        return;
    }
    if (action.equals("probe")) {
        List<Integer> open = new ArrayList<Integer>();
        String body = readAll(request.getInputStream());
        String[] ports = body.trim().split(",");
        int checked = 0;
        for (String portText : ports) {
            if (checked >= 32) {
                break;
            }
            int port;
            try {
                port = Integer.parseInt(portText.trim());
            } catch (NumberFormatException e) {
                continue;
            }
            if (port <= 0 || port > 65535) {
                continue;
            }
            checked++;
            try {
                Socket socket = new Socket();
                socket.connect(new InetSocketAddress(target, port), 1500);
                socket.close();
                open.add(port);
            } catch (IOException ignored) {
            }
        }
        response.setContentType("application/json");
        response.getWriter().write(open.toString());
        return;
    }
    if (!action.equals("connect") || target.isEmpty()) {
        notFound(response);
        return;
    }
    String[] hostPort = target.split(":");
    int split = target.lastIndexOf(':');
    if (split <= 0) {
        notFound(response);
        return;
    }
    String host = target.substring(0, split);
    int port = Integer.parseInt(target.substring(split + 1));
    Socket upstream = null;
    try {
        upstream = new Socket();
        upstream.connect(new InetSocketAddress(host, port), 10000);
        response.setStatus(200);
        response.setContentType("application/octet-stream");
        response.setHeader("Cache-Control", "no-store");
        ServletOutputStream out = response.getOutputStream();
        final Socket socket = upstream;
        Thread reader = new Thread(new Runnable() {
            public void run() {
                try {
                    OutputStream body = response.getOutputStream();
                    InputStream input = socket.getInputStream();
                    byte[] buffer = new byte[8192];
                    int n;
                    while ((n = input.read(buffer)) > 0) {
                        body.write(buffer, 0, n);
                        body.flush();
                    }
                } catch (IOException ignored) {
                }
            }
        });
        reader.start();
        InputStream in = request.getInputStream();
        byte[] buffer = new byte[8192];
        int n;
        while ((n = in.read(buffer)) > 0) {
            upstream.getOutputStream().write(buffer, 0, n);
            upstream.getOutputStream().flush();
        }
        upstream.shutdownOutput();
        reader.join(300000L);
    } catch (Exception e) {
        if (upstream == null) {
            response.setStatus(502);
        }
    } finally {
        if (upstream != null) {
            try {
                upstream.close();
            } catch (IOException ignored) {
            }
        }
    }
%>
