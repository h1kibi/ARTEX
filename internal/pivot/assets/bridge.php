<?php
// Minimal relay endpoint. The access token, header name and expiry are
// generated per deployment. Any mismatch returns a plain 404 page.
$__token  = '__BRIDGE_TOKEN__';
$__header = '__BRIDGE_HEADER__';
$__expiry = __BRIDGE_EXPIRY__;
$__mode   = '__BRIDGE_MODE__';

function __not_found() {
    http_response_code(404);
    header('Content-Type: text/html; charset=utf-8');
    echo "<!DOCTYPE html><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>";
    exit;
}

if (time() > $__expiry) {
    __not_found();
}
$__key = 'HTTP_' . strtoupper(str_replace('-', '_', $__header));
$__value = isset($_SERVER[$__key]) ? (string) $_SERVER[$__key] : '';
$__parts = explode('.', $__value);
if (count($__parts) !== 4) {
    __not_found();
}
list($__exp, $__action, $__target64, $__sig) = $__parts;
if ((int) $__exp > (int) $__expiry || (int) $__exp < time()) {
    __not_found();
}
$__message = $__exp . '.' . $__action . '.' . $__target64;
if (!hash_equals(hash_hmac('sha256', $__message, $__token), $__sig)) {
    __not_found();
}
$__target = base64_decode(strtr($__target64, '-_', '+/'), true);
if ($__target === false) {
    __not_found();
}
if ($__action === 'ping') {
    header('Content-Type: text/plain');
    echo 'ok';
    exit;
}
if ($__action === 'probe') {
    $__ports = array();
    foreach (explode(',', (string) file_get_contents('php://input')) as $__port) {
        $__port = (int) trim($__port);
        if ($__port > 0 && $__port < 65536) {
            $__ports[] = $__port;
        }
        if (count($__ports) >= 32) {
            break;
        }
    }
    $__open = array();
    $__sockets = array();
    $__targets = array();
    foreach ($__ports as $__port) {
        $__errno = 0;
        $__error = '';
        $__socket = @stream_socket_client('tcp://' . $__target . ':' . $__port, $__errno, $__error, 2, STREAM_CLIENT_ASYNC_CONNECT | STREAM_CLIENT_CONNECT);
        if ($__socket !== false) {
            $__sockets[] = $__socket;
            $__targets[(int) $__socket] = $__port;
        }
    }
    $__deadline = microtime(true) + 3.0;
    while (count($__sockets) > 0 && microtime(true) < $__deadline) {
        $__write = null;
        $__except = $__sockets;
        $__read = null;
        $__left = $__deadline - microtime(true);
        if ($__left <= 0) {
            break;
        }
        $__ready = @stream_select($__read, $__write, $__except, (int) $__left, 200000);
        if ($__ready === false) {
            break;
        }
        foreach ($__sockets as $__index => $__socket) {
            if (in_array($__socket, $__except, true)) {
                fclose($__socket);
                unset($__sockets[$__index]);
                continue;
            }
            $__peer = @stream_socket_get_name($__socket, true);
            $__local = @stream_socket_get_name($__socket, false);
            if ($__peer !== false && $__local !== false) {
                $__open[] = $__targets[(int) $__socket];
                fclose($__socket);
                unset($__sockets[$__index]);
            }
        }
    }
    foreach ($__sockets as $__socket) {
        fclose($__socket);
    }
    header('Content-Type: application/json');
    echo json_encode(array_values($__open));
    exit;
}
if ($__action !== 'connect' || $__target === '') {
    __not_found();
}
$__errno = 0;
$__error = '';
$__upstream = @stream_socket_client('tcp://' . $__target, $__errno, $__error, 10);
if ($__upstream === false) {
    http_response_code(502);
    exit;
}
header('Content-Type: application/octet-stream');
header('Cache-Control: no-store');
while (ob_get_level() > 0) {
    ob_end_flush();
}
$__input = fopen('php://input', 'rb');
stream_set_blocking($__input, false);
stream_set_blocking($__upstream, false);
$__openIn = true;
$__openOut = true;
$__last = microtime(true);
while ($__openIn || $__openOut) {
    $__read = array();
    $__write = array();
    if ($__openIn) {
        $__read[] = $__input;
    }
    if ($__openOut) {
        $__read[] = $__upstream;
    }
    $__except = null;
    $__ready = @stream_select($__read, $__write, $__except, 1);
    if ($__ready === false) {
        break;
    }
    foreach ($__read as $__stream) {
        $__chunk = @fread($__stream, 65536);
        if ($__chunk === false || ($__chunk === '' && feof($__stream))) {
            if ($__stream === $__input) {
                $__openIn = false;
                @stream_socket_shutdown($__upstream, STREAM_SHUT_WR);
            } else {
                $__openOut = false;
            }
            continue;
        }
        if ($__chunk === '') {
            continue;
        }
        $__last = microtime(true);
        if ($__stream === $__input) {
            @fwrite($__upstream, $__chunk);
        } else {
            echo $__chunk;
            @flush();
        }
    }
    if (microtime(true) - $__last > 300 && $__mode !== 'classic') {
        break;
    }
}
fclose($__input);
fclose($__upstream);
