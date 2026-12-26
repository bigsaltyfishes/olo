//! Akarin network topology (`libruruka_sysinfo`).

use std::{
    net::{IpAddr, Ipv4Addr, TcpStream},
    time::Duration,
};

use olo_pal_core_api::{
    PalError, PalResult,
    net::{
        NetChangeEvent, NetInterfaceInfo, NetTopologyProvider as NetTopologyProviderTrait,
        RouteInfo, RouteWatcher as RouteWatcherTrait,
        SocketStatsProvider as SocketStatsProviderTrait, TcpMetrics,
    },
};

use crate::sysinfo_ffi::{
    RURUKA_NET_IF_LOOPBACK, RURUKA_NET_IF_RUNNING, RURUKA_NET_IF_UP, RurukaDefaultRoute,
    RurukaNetIfInfo, cbuf_to_string, ruruka_sysinfo_default_route, ruruka_sysinfo_list_netifs,
};

#[derive(Debug, Default, Clone, Copy)]
pub struct NetTopologyProvider;

impl NetTopologyProviderTrait for NetTopologyProvider {
    fn list_interfaces() -> PalResult<Vec<NetInterfaceInfo>> {
        let mut buf: Vec<RurukaNetIfInfo> = vec![unsafe { std::mem::zeroed() }; 64];
        let n = unsafe { ruruka_sysinfo_list_netifs(buf.as_mut_ptr(), buf.len() as u32) };
        if n <= 0 {
            return Ok(Vec::new());
        }
        Ok(buf[..(n as usize).min(buf.len())]
            .iter()
            .map(|i| {
                let mut addresses = Vec::new();
                if i.has_ipv4 != 0 {
                    addresses.push(IpAddr::V4(Ipv4Addr::from(i.ipv4)));
                }
                let mac_address = Some(format!(
                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    i.mac[0], i.mac[1], i.mac[2], i.mac[3], i.mac[4], i.mac[5]
                ));
                NetInterfaceInfo {
                    index: i.if_index,
                    name: cbuf_to_string(&i.name),
                    is_up: (i.flags & RURUKA_NET_IF_UP) != 0,
                    is_loopback: (i.flags & RURUKA_NET_IF_LOOPBACK) != 0,
                    is_wireless: false,
                    carrier: Some((i.flags & RURUKA_NET_IF_RUNNING) != 0),
                    mac_address,
                    speed_mbps: None,
                    mtu: Some(i.mtu),
                    addresses,
                }
            })
            .collect())
    }

    fn route_for(destination: IpAddr) -> PalResult<Option<RouteInfo>> {
        let mut route: RurukaDefaultRoute = unsafe { std::mem::zeroed() };
        let is_v6 = u8::from(destination.is_ipv6());
        if unsafe { ruruka_sysinfo_default_route(is_v6, &mut route) } != 0 {
            return Ok(None);
        }
        let interface = cbuf_to_string(&route.if_name);
        if interface.is_empty() {
            return Ok(None);
        }
        let mut buf: Vec<RurukaNetIfInfo> = vec![unsafe { std::mem::zeroed() }; 64];
        let n = unsafe { ruruka_sysinfo_list_netifs(buf.as_mut_ptr(), buf.len() as u32) };
        let mut source = None;
        let mut gateway = None;
        if n > 0 {
            if let Some(iface) = buf[..(n as usize).min(buf.len())]
                .iter()
                .find(|i| i.if_index == route.if_index)
            {
                if iface.has_ipv4 != 0 {
                    source = Some(IpAddr::V4(Ipv4Addr::from(iface.ipv4)));
                }
                if iface.has_gateway != 0 {
                    gateway = Some(IpAddr::V4(Ipv4Addr::from(iface.gateway)));
                }
            }
        }
        Ok(Some(RouteInfo {
            interface,
            interface_index: route.if_index,
            gateway,
            pref_src: source,
        }))
    }

    fn available_congestion_controls() -> PalResult<Vec<String>> { Ok(Vec::new()) }
    fn active_congestion_control() -> PalResult<Option<String>> { Ok(None) }
}

pub struct RouteWatcher {
    queue: ruruka_ipc::IpcRef<object_sdk::ipc::EventQueue>,
    wake_signal: ruruka_ipc::IpcRef<object_sdk::ipc::EventSignal>,
    dev_signal: Option<ruruka_ipc::IpcRef<object_sdk::ipc::EventSignal>>,
    dhcp_signal: Option<ruruka_ipc::IpcRef<object_sdk::ipc::EventSignal>>,
}

impl std::fmt::Debug for RouteWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteWatcher")
            .field("queue", &self.queue.cptr().raw())
            .field("has_dev_watch", &self.dev_signal.is_some())
            .field("has_dhcp_watch", &self.dhcp_signal.is_some())
            .finish()
    }
}

impl RouteWatcher {
    const KEY_WAKE: u64 = 1;
    const KEY_DEV: u64 = 2;
    const KEY_DHCP: u64 = 3;
    const WATCH_MASK: u32 =
        ipc_abi::EVENT_SIGNAL_READABLE | ipc_abi::EVENT_SIGNAL_USER_MASK;

    fn arm_signal(&self, sig: &ruruka_ipc::IpcRef<object_sdk::ipc::EventSignal>, key: u64) -> PalResult<u32> {
        let q = crate::ooipc::borrow_proxy::<object_sdk::ipc::EventQueue, _>(
            self.queue.cptr(),
            object_sdk::ipc::EventQueueProxy::new,
        )
        .ok_or_else(|| PalError::Backend("invalid RouteWatcher EventQueue cptr".into()))?;
        match q.bind(
            sig.cptr().raw(),
            0,
            key,
            Self::WATCH_MASK,
            ipc_abi::EVENT_BIND_ONESHOT | ipc_abi::EVENT_BIND_RETURN_IF_READY,
        ) {
            Ok(Ok(ready)) => Ok(ready),
            Ok(Err(object_sdk::ipc::EventControlError::AlreadyBound)) => Ok(0),
            Ok(Err(_)) => Err(PalError::Backend("RouteWatcher bind failed".into())),
            Err(_) => Err(PalError::Backend("RouteWatcher bind IPC error".into())),
        }
    }

    fn clear_signal(sig: &ruruka_ipc::IpcRef<object_sdk::ipc::EventSignal>) {
        if let Some(proxy) = crate::ooipc::borrow_proxy::<object_sdk::ipc::EventSignal, _>(
            sig.cptr(),
            object_sdk::ipc::EventSignalProxy::new,
        ) {
            let _ = proxy.signal(ipc_abi::EVENT_SIGNAL_USER_MUTABLE_MASK, 0);
        }
    }
}

impl RouteWatcherTrait for RouteWatcher {
    fn open() -> PalResult<Self> {
        let queue = match object_sdk::ipc::EventQueueStaticProxy::create(32) {
            Ok(Ok(q)) => q,
            Ok(Err(_)) => return Err(PalError::Backend("EventQueue::create failed".into())),
            Err(_) => return Err(PalError::Backend("EventQueue::create IPC error".into())),
        };
        let wake_signal = match object_sdk::ipc::EventSignalStaticProxy::create(0) {
            Ok(Ok(s)) => s,
            Ok(Err(_)) => return Err(PalError::Backend("EventSignal::create failed".into())),
            Err(_) => return Err(PalError::Backend("EventSignal::create IPC error".into())),
        };

        let mut dev_signal = None;
        if let Some(devmgr_cptr) = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_DEVMGR_CPTR)
            && let Some(devmgr) = crate::ooipc::borrow_proxy::<
                devmgr_sdk::contract::DeviceManager,
                _,
            >(devmgr_cptr, devmgr_sdk::contract::DeviceManagerProxy::new)
            && let Ok(Ok(sig)) = object_sdk::ipc::EventSignalStaticProxy::create(0)
            && let Ok(dup) = sig.try_derive(ruruka_ipc::Rights::ALL, ruruka_ipc::InterfaceMask::ALL)
            && matches!(devmgr.watch_net_devices(dup), Ok(Ok(())))
        {
            dev_signal = Some(sig);
        }

        let mut dhcp_signal = None;
        if let Some(net_cptr) = crate::ooipc::resolve_service_cptr(ipc_abi::AT_RURUKA_NET_CPTR)
            && let Some(netd) = crate::ooipc::borrow_proxy::<
                net_sdk::contract::NetService,
                _,
            >(net_cptr, net_sdk::contract::NetServiceProxy::new)
            && let Ok(Ok(sig)) = object_sdk::ipc::EventSignalStaticProxy::create(0)
            && let Ok(dup) = sig.try_derive(ruruka_ipc::Rights::ALL, ruruka_ipc::InterfaceMask::ALL)
            && netd.watch_dhcp(dup).is_ok()
        {
            dhcp_signal = Some(sig);
        }

        if dev_signal.is_none() && dhcp_signal.is_none() {
            return Err(PalError::Unsupported("net::RouteWatcher (no devmgr/netd watch cap)"));
        }

        Ok(Self { queue, wake_signal, dev_signal, dhcp_signal })
    }

    fn wake(&self) -> PalResult<()> {
        let proxy = crate::ooipc::borrow_proxy::<object_sdk::ipc::EventSignal, _>(
            self.wake_signal.cptr(),
            object_sdk::ipc::EventSignalProxy::new,
        )
        .ok_or_else(|| PalError::Backend("invalid wake EventSignal cptr".into()))?;
        match proxy.signal(0, ipc_abi::EVENT_SIGNAL_USER_0) {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(_)) => Err(PalError::Backend("RouteWatcher wake failed".into())),
            Err(_) => Err(PalError::Backend("RouteWatcher wake IPC error".into())),
        }
    }

    fn wait_event(&self, timeout: Option<Duration>) -> PalResult<Option<NetChangeEvent>> {
        if self.arm_signal(&self.wake_signal, Self::KEY_WAKE)? != 0 {
            Self::clear_signal(&self.wake_signal);
            return Ok(None);
        }
        if let Some(sig) = &self.dev_signal
            && self.arm_signal(sig, Self::KEY_DEV)? != 0
        {
            Self::clear_signal(sig);
            return Ok(Some(NetChangeEvent::LinkChanged));
        }
        if let Some(sig) = &self.dhcp_signal
            && self.arm_signal(sig, Self::KEY_DHCP)? != 0
        {
            Self::clear_signal(sig);
            return Ok(Some(NetChangeEvent::AddressChanged));
        }

        let q = crate::ooipc::borrow_proxy::<object_sdk::ipc::EventQueue, _>(
            self.queue.cptr(),
            object_sdk::ipc::EventQueueProxy::new,
        )
        .ok_or_else(|| PalError::Backend("invalid RouteWatcher EventQueue cptr".into()))?;
        let timeout_ns = timeout.map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        match q.wait(8, timeout_ns) {
            Ok(Ok(packets)) => {
                let mut event = None;
                for pkt in packets.iter() {
                    match pkt.key {
                        Self::KEY_WAKE => Self::clear_signal(&self.wake_signal),
                        Self::KEY_DEV => {
                            if let Some(sig) = &self.dev_signal {
                                Self::clear_signal(sig);
                            }
                            event = Some(NetChangeEvent::LinkChanged);
                        }
                        Self::KEY_DHCP => {
                            if let Some(sig) = &self.dhcp_signal {
                                Self::clear_signal(sig);
                            }
                            event.get_or_insert(NetChangeEvent::AddressChanged);
                        }
                        _ => {}
                    }
                }
                Ok(event)
            }
            Ok(Err(object_sdk::ipc::EventControlError::TimedOut)) => Ok(None),
            Ok(Err(_)) => Err(PalError::Backend("RouteWatcher wait failed".into())),
            Err(_) => Err(PalError::Backend("RouteWatcher wait IPC error".into())),
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SocketStatsProvider;

impl SocketStatsProviderTrait for SocketStatsProvider {
    fn tcp_metrics(_stream: &TcpStream) -> PalResult<TcpMetrics> {
        Err(PalError::Unsupported("net::tcp_metrics"))
    }
}
