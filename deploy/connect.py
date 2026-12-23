"""Ограниченный локальный CONNECT для отдельной сети k3d. Не завершает TLS."""

import asyncio
import ipaddress
import re
import socket
import ssl
import sys

# Дополнительно к классификации IANA исключаем переходные сети и инфраструктуру.
SPECIAL = tuple(map(ipaddress.ip_network, (
    "168.63.129.16/32", "192.0.0.0/24", "192.88.99.0/24",
    "2001::/23", "2002::/16", "3fff::/20",
)))
PUBLIC_V6 = ipaddress.ip_network("2000::/3")
ENGINES = {
    "bing": {"www.bing.com"},
    "bing images": {"www.bing.com"},
    "yandex": {"yandex.ru"},
    "yandex images": {"yandex.ru"},
    "duckduckgo": {"html.duckduckgo.com"},
    "wikipedia": {"ru.wikipedia.org", "en.wikipedia.org"},
    "braveapi": {"api.search.brave.com"},
}


def destination(request, allowed):
    """Только CONNECT без тела и лишних заголовков. Запрос HTTP/1.0 может не иметь Host."""
    line, *headers = request.decode("ascii").removesuffix("\r\n\r\n").split("\r\n")
    match = re.fullmatch(r"CONNECT ((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}):443 HTTP/1\.([01])", line)
    if not match:
        raise ValueError
    host = match[1]
    if len(host) > 253 or host.endswith((".localhost", ".local", ".internal", ".svc", ".lan", ".home.arpa")):
        raise ValueError
    if allowed is not None and host not in allowed:
        raise ValueError
    seen = set()
    for header in headers:
        key, sep, value = header.lower().partition(":")
        if not sep or key in seen or key not in {"host", "user-agent", "accept", "proxy-connection"}:
            raise ValueError
        if key == "host" and value.strip() not in {host, host + ":443"}:
            raise ValueError
        seen.add(key)
    if match[2] == "1" and "host" not in seen:
        raise ValueError
    return host


def validate(addresses, blocked):
    """Даже одно внутреннее AAAA блокирует весь ответ. Сеть k3d здесь только IPv4."""
    if not addresses or len(addresses) > 32:
        raise ValueError
    candidates = []
    for item in addresses:
        ip = ipaddress.ip_address(item)
        if (not ip.is_global or ip.is_multicast or ip.is_reserved
                or (ip.version == 6 and ip not in PUBLIC_V6)
                or any(ip in network for network in SPECIAL + blocked)):
            raise ValueError
        if ip.version == 4:
            candidates.append(str(ip))
    if not candidates:
        raise ValueError
    return candidates[0]


async def resolve(host, blocked):
    """Разрешаем абсолютное имя один раз для каждого семейства. Сбой DNS закрывает доступ."""
    async def lookup(family):
        try:
            records = await asyncio.get_running_loop().getaddrinfo(
                host + ".", 443, family=family, type=socket.SOCK_STREAM
            )
        except socket.gaierror as error:
            # Для CNAME без AAAA getaddrinfo может вернуть EAI_NONAME.
            # Без проверенного публичного IPv4 соединение всё равно запрещено.
            if error.errno == socket.EAI_NODATA or (family == socket.AF_INET6 and error.errno == socket.EAI_NONAME):
                return []
            raise
        return [r[4][0] for r in records]

    a, aaaa = await asyncio.gather(lookup(socket.AF_INET), lookup(socket.AF_INET6))
    if not a and not aaaa:
        raise socket.gaierror
    return validate(a + aaaa, blocked)


async def client_hello(reader, host):
    """Проверяем SNI до соединения с сайтом. Отправляем клиентские байты без изменений."""
    inbox = ssl.MemoryBIO()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    names = []

    def record_name(_stream, name, _context):
        names.append(name)
        return ssl.ALERT_DESCRIPTION_ACCESS_DENIED

    context.sni_callback = record_name
    stream = context.wrap_bio(inbox, ssl.MemoryBIO(), server_side=True)
    data = bytearray()
    while len(data) < 32768:
        packet = await reader.read(4096)
        if not packet:
            break
        data.extend(packet)
        inbox.write(packet)
        try:
            stream.do_handshake()
        except ssl.SSLWantReadError:
            continue
        except ssl.SSLError:
            if names == [host]:
                return data
        break
    raise ValueError


async def relay(reader, writer, remaining):
    """Ограничиваем суммарный объём, закрываем туннель при EOF в любом направлении."""
    while packet := await reader.read(32768):
        remaining -= len(packet)
        if remaining < 0:
            raise ValueError
        writer.write(packet)
        await writer.drain()


async def tunnel(reader, writer, allowed, blocked):
    """Публичный адрес проверен до выдачи 200, подключение только по литералу."""
    try:
        async with asyncio.timeout(5):
            request = await reader.readuntil(b"\r\n\r\n")
            host = destination(request, allowed)
            address = await resolve(host, blocked)
    except (socket.gaierror, TimeoutError, ValueError) as error:
        # До TLS возвращаем только фиксированную категорию, без имени, адреса и ответа DNS.
        status, reason = ("502 Bad Gateway", "DNS") if isinstance(error, socket.gaierror) else (
            ("504 Gateway Timeout", "TIMEOUT") if isinstance(error, TimeoutError) else ("403 Forbidden", "POLICY")
        )
        detail = f"X-Reader-Error: {reason}\r\n" if allowed is None else ""
        writer.write(f"HTTP/1.1 {status}\r\n{detail}Content-Length: 0\r\n\r\n".encode())
        await writer.drain()
        return
    writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
    await writer.drain()
    hello = await client_hello(reader, host)
    remote, upstream = await asyncio.open_connection(
        address, 443, family=socket.AF_INET, flags=socket.AI_NUMERICHOST
    )
    try:
        upstream.write(hello)
        await upstream.drain()
        # Лимит туннеля включает TLS, заголовки и служебные байты HTTP поверх 10 МиБ HTML.
        limit = (12 if allowed is None else 4) * 1024 * 1024
        tasks = [asyncio.create_task(relay(reader, upstream, 128 * 1024)),
                 asyncio.create_task(relay(remote, writer, limit))]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        upstream.close()


async def serve(clients, engines, blocked):
    """Выделенный экземпляр для поиска или чтения. Нет публикации порта или журнала запросов."""
    allowed = None if engines == ["reader"] else set().union(*(ENGINES[name] for name in engines))
    slots = asyncio.Semaphore(24)

    async def handle(reader, writer):
        try:
            if not slots.locked() and writer.get_extra_info("peername")[0] in clients:
                async with slots, asyncio.timeout(16):
                    await tunnel(reader, writer, allowed, blocked)
        except (OSError, ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            pass
        finally:
            writer.close()

    async with await asyncio.start_server(handle, "0.0.0.0", 3128, limit=4096, backlog=32) as server:
        await server.serve_forever()


if __name__ == "__main__":
    peers = {str(ipaddress.IPv4Address(item)) for item in sys.argv[1].split(",")}
    asyncio.run(serve(peers, sys.argv[2].split(","), tuple(map(ipaddress.ip_network, sys.argv[3:]))))
