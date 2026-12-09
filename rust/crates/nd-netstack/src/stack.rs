// SPDX-License-Identifier: GPL-2.0-only
//! Async user-mode IPv6/TCP/UDP stack driven by `smoltcp` over `ChannelDevice`.

use crate::device::ChannelDevice;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv6Address};
use std::collections::HashMap;
use std::io;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, watch, Notify};

const TCP_BUF_BYTES: usize = 256 * 1024;
const UDP_META_SLOTS: usize = 64;
const UDP_PAYLOAD_BYTES: usize = 64 * 1024;

fn eui64(mac: [u8; 6]) -> Ipv6Addr {
    Ipv6Addr::from([
        0xfe,
        0x80,
        0,
        0,
        0,
        0,
        0,
        0,
        mac[0] ^ 0x02,
        mac[1],
        mac[2],
        0xff,
        0xfe,
        mac[3],
        mac[4],
        mac[5],
    ])
}

#[derive(Default)]
struct Wakers {
    tcp_rx: HashMap<SocketHandle, Waker>,
    tcp_tx: HashMap<SocketHandle, Waker>,
    udp_rx: HashMap<SocketHandle, Waker>,
}

struct Inner {
    device: ChannelDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    wakers: Wakers,
    ephemeral_port: u16,
    started: std::time::Instant,
}

impl Inner {
    fn now(&self) -> SmolInstant {
        SmolInstant::from_micros(self.started.elapsed().as_micros() as i64)
    }

    fn next_port(&mut self) -> u16 {
        let p = self.ephemeral_port;
        self.ephemeral_port = if p >= 64000 { 49152 } else { p + 1 };
        p
    }

    fn poll(&mut self, eth_tx: &mpsc::Sender<Vec<u8>>) -> Option<Duration> {
        let now = self.now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        while let Some(frame) = self.device.tx_queue.pop_front() {
            let _ = eth_tx.try_send(frame);
        }

        // Wake any TCP/UDP tasks whose socket readiness may have changed.
        for (h, w) in self.wakers.tcp_rx.drain().collect::<Vec<_>>() {
            let sock = self.sockets.get::<tcp::Socket>(h);
            if sock.can_recv() || !sock.may_recv() || sock.state() == tcp::State::Closed {
                w.wake();
            } else {
                self.wakers.tcp_rx.insert(h, w);
            }
        }
        for (h, w) in self.wakers.tcp_tx.drain().collect::<Vec<_>>() {
            let sock = self.sockets.get::<tcp::Socket>(h);
            if sock.can_send() || sock.is_active() && sock.state() == tcp::State::Established || !sock.may_send() {
                w.wake();
            } else {
                self.wakers.tcp_tx.insert(h, w);
            }
        }
        for (h, w) in self.wakers.udp_rx.drain().collect::<Vec<_>>() {
            if self.sockets.get::<udp::Socket>(h).can_recv() {
                w.wake();
            } else {
                self.wakers.udp_rx.insert(h, w);
            }
        }

        self.iface.poll_delay(now, &self.sockets).map(|d| Duration::from_micros(d.total_micros()))
    }
}

pub struct NetStack {
    pub local_ip: Ipv6Addr,
    inner: Arc<Mutex<Inner>>,
    wake: Arc<Notify>,
}

impl NetStack {
    pub fn start(
        mac: [u8; 6],
        mtu: usize,
        mut eth_rx: mpsc::Receiver<Vec<u8>>,
        eth_tx: mpsc::Sender<Vec<u8>>,
        mut stop: watch::Receiver<bool>,
    ) -> Arc<Self> {
        let local_ip = eui64(mac);
        let started = std::time::Instant::now();
        let now = SmolInstant::from_micros(0);
        let mut device = ChannelDevice::new(mtu);
        let cfg = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
        let mut iface = Interface::new(cfg, &mut device, now);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(local_ip.into()), 64));
        });
        let _ = iface.join_multicast_group(IpAddress::Ipv6(Ipv6Address::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb)));

        let stack = Arc::new(NetStack {
            local_ip,
            inner: Arc::new(Mutex::new(Inner {
                device,
                iface,
                sockets: SocketSet::new(vec![]),
                wakers: Wakers::default(),
                ephemeral_port: 49152,
                started,
            })),
            wake: Arc::new(Notify::new()),
        });

        let st = stack.clone();
        tokio::spawn(async move {
            loop {
                let delay = st.inner.lock().unwrap().poll(&eth_tx).unwrap_or(Duration::from_millis(20)).min(Duration::from_millis(20));
                tokio::select! {
                    _ = stop.changed() => break,
                    _ = st.wake.notified() => {}
                    _ = tokio::time::sleep(delay) => {}
                    Some(frame) = eth_rx.recv() => {
                        let mut g = st.inner.lock().unwrap();
                        if g.device.rx_queue.len() < 1024 {
                            g.device.rx_queue.push_back(frame);
                        }
                        while let Ok(more) = eth_rx.try_recv() {
                            if g.device.rx_queue.len() < 1024 {
                                g.device.rx_queue.push_back(more);
                            }
                        }
                    }
                }
            }
        });

        stack
    }

    fn new_tcp_handle(&self) -> SocketHandle {
        let rx_buf = tcp::SocketBuffer::new(vec![0; TCP_BUF_BYTES]);
        let tx_buf = tcp::SocketBuffer::new(vec![0; TCP_BUF_BYTES]);
        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
        sock.set_nagle_enabled(false);
        self.inner.lock().unwrap().sockets.add(sock)
    }
}

pub struct UserTcpListener {
    stack: Arc<NetStack>,
    port: u16,
    handle: SocketHandle,
}

impl UserTcpListener {
    pub fn bind(stack: &Arc<NetStack>, port: u16) -> io::Result<Self> {
        let handle = stack.new_tcp_handle();
        {
            let mut g = stack.inner.lock().unwrap();
            let sock = g.sockets.get_mut::<tcp::Socket>(handle);
            sock.listen(port).map_err(|e| io::Error::new(io::ErrorKind::AddrInUse, format!("{e:?}")))?;
        }
        stack.wake.notify_one();
        Ok(UserTcpListener {
            stack: stack.clone(),
            port,
            handle,
        })
    }

    pub async fn accept(&mut self) -> io::Result<(UserTcpStream, SocketAddrV6)> {
        loop {
            let ready = {
                let g = self.stack.inner.lock().unwrap();
                let sock = g.sockets.get::<tcp::Socket>(self.handle);
                if sock.is_active() && sock.state() == tcp::State::Established {
                    sock.remote_endpoint().map(|ep| match ep.addr {
                        IpAddress::Ipv6(v6) => SocketAddrV6::new(v6.into(), ep.port, 0, 0),
                    })
                } else {
                    None
                }
            };
            if let Some(peer) = ready {
                let accepted_handle = self.handle;
                let next_handle = self.stack.new_tcp_handle();
                {
                    let mut g = self.stack.inner.lock().unwrap();
                    let sock = g.sockets.get_mut::<tcp::Socket>(next_handle);
                    sock.listen(self.port).map_err(|e| io::Error::other(format!("{e:?}")))?;
                }
                self.handle = next_handle;
                self.stack.wake.notify_one();
                return Ok((
                    UserTcpStream {
                        stack: self.stack.clone(),
                        handle: accepted_handle,
                    },
                    peer,
                ));
            }
            std::future::poll_fn(|cx| {
                let mut g = self.stack.inner.lock().unwrap();
                let sock = g.sockets.get::<tcp::Socket>(self.handle);
                if sock.is_active() && sock.state() == tcp::State::Established {
                    Poll::Ready(())
                } else {
                    g.wakers.tcp_tx.insert(self.handle, cx.waker().clone());
                    Poll::Pending
                }
            })
            .await;
        }
    }
}

pub struct UserTcpStream {
    stack: Arc<NetStack>,
    handle: SocketHandle,
}

impl UserTcpStream {
    pub async fn connect(stack: &Arc<NetStack>, remote: SocketAddrV6) -> io::Result<Self> {
        let handle = stack.new_tcp_handle();
        {
            let mut g = stack.inner.lock().unwrap();
            let port = g.next_port();
            let remote_ep = IpEndpoint::new(IpAddress::Ipv6((*remote.ip()).into()), remote.port());
            let Inner { iface, sockets, .. } = &mut *g;
            let sock = sockets.get_mut::<tcp::Socket>(handle);
            sock.connect(iface.context(), remote_ep, port)
                .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, format!("{e:?}")))?;
        }
        stack.wake.notify_one();

        std::future::poll_fn(|cx| {
            let mut g = stack.inner.lock().unwrap();
            let sock = g.sockets.get::<tcp::Socket>(handle);
            match sock.state() {
                tcp::State::Established => Poll::Ready(Ok(())),
                tcp::State::Closed => Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionRefused, "tcp closed"))),
                _ => {
                    g.wakers.tcp_tx.insert(handle, cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await?;

        Ok(UserTcpStream {
            stack: stack.clone(),
            handle,
        })
    }
}

impl AsyncRead for UserTcpStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut g = self.stack.inner.lock().unwrap();
        let sock = g.sockets.get_mut::<tcp::Socket>(self.handle);
        if sock.can_recv() {
            let dst = buf.initialize_unfilled();
            match sock.recv_slice(dst) {
                Ok(n) => {
                    buf.advance(n);
                    self.stack.wake.notify_one();
                    Poll::Ready(Ok(()))
                }
                Err(e) => Poll::Ready(Err(io::Error::other(format!("{e:?}")))),
            }
        } else if !sock.may_recv() || sock.state() == tcp::State::Closed {
            Poll::Ready(Ok(()))
        } else {
            g.wakers.tcp_rx.insert(self.handle, cx.waker().clone());
            Poll::Pending
        }
    }
}

impl AsyncWrite for UserTcpStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let mut g = self.stack.inner.lock().unwrap();
        let sock = g.sockets.get_mut::<tcp::Socket>(self.handle);
        if sock.can_send() {
            match sock.send_slice(buf) {
                Ok(n) => {
                    self.stack.wake.notify_one();
                    Poll::Ready(Ok(n))
                }
                Err(e) => Poll::Ready(Err(io::Error::other(format!("{e:?}")))),
            }
        } else if !sock.may_send() || sock.state() == tcp::State::Closed {
            Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "tcp closed")))
        } else {
            g.wakers.tcp_tx.insert(self.handle, cx.waker().clone());
            Poll::Pending
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stack.wake.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        {
            let mut g = self.stack.inner.lock().unwrap();
            g.sockets.get_mut::<tcp::Socket>(self.handle).close();
        }
        self.stack.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for UserTcpStream {
    fn drop(&mut self) {
        let mut g = self.stack.inner.lock().unwrap();
        g.sockets.get_mut::<tcp::Socket>(self.handle).close();
        g.wakers.tcp_rx.remove(&self.handle);
        g.wakers.tcp_tx.remove(&self.handle);
        self.stack.wake.notify_one();
    }
}

pub struct UserUdpSocket {
    stack: Arc<NetStack>,
    handle: SocketHandle,
}

impl UserUdpSocket {
    pub fn bind(stack: &Arc<NetStack>, port: u16) -> io::Result<Self> {
        let rx_meta = vec![udp::PacketMetadata::EMPTY; UDP_META_SLOTS];
        let tx_meta = vec![udp::PacketMetadata::EMPTY; UDP_META_SLOTS];
        let rx_buf = udp::PacketBuffer::new(rx_meta, vec![0; UDP_PAYLOAD_BYTES]);
        let tx_buf = udp::PacketBuffer::new(tx_meta, vec![0; UDP_PAYLOAD_BYTES]);
        let mut sock = udp::Socket::new(rx_buf, tx_buf);
        sock.bind(port).map_err(|e| io::Error::new(io::ErrorKind::AddrInUse, format!("{e:?}")))?;
        let handle = stack.inner.lock().unwrap().sockets.add(sock);
        stack.wake.notify_one();
        Ok(UserUdpSocket {
            stack: stack.clone(),
            handle,
        })
    }

    pub fn send_to(&self, data: &[u8], remote: SocketAddrV6) -> io::Result<()> {
        let mut g = self.stack.inner.lock().unwrap();
        let sock = g.sockets.get_mut::<udp::Socket>(self.handle);
        let ep = IpEndpoint::new(IpAddress::Ipv6((*remote.ip()).into()), remote.port());
        sock.send_slice(data, ep)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        self.stack.wake.notify_one();
        Ok(())
    }

    pub async fn recv_from(&self, out: &mut [u8]) -> io::Result<(usize, SocketAddrV6)> {
        std::future::poll_fn(|cx| {
            let mut g = self.stack.inner.lock().unwrap();
            let sock = g.sockets.get_mut::<udp::Socket>(self.handle);
            if sock.can_recv() {
                match sock.recv_slice(out) {
                    Ok((n, meta)) => {
                        let IpAddress::Ipv6(v6) = meta.endpoint.addr;
                        Poll::Ready(Ok((n, SocketAddrV6::new(v6.into(), meta.endpoint.port, 0, 0))))
                    }
                    Err(e) => Poll::Ready(Err(io::Error::other(format!("{e:?}")))),
                }
            } else {
                g.wakers.udp_rx.insert(self.handle, cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }
}
