use serde::de::DeserializeOwned;
use tauri::{
    plugin::{PluginApi, PluginHandle},
    AppHandle, Runtime,
};

use crate::{MobileConnectRequest, MobileVpnStatusResponse, Result};

#[cfg(target_os = "ios")]
tauri::ios_plugin_binding!(init_plugin_kestrel_vpn);

pub fn init<R: Runtime, C: DeserializeOwned>(
    _app: &AppHandle<R>,
    api: PluginApi<R, C>,
) -> Result<KestrelVpn<R>> {
    #[cfg(target_os = "android")]
    let handle = api.register_android_plugin("io.kestrel.vpn.plugin", "KestrelVpnPlugin")?;
    #[cfg(target_os = "ios")]
    let handle = api.register_ios_plugin(init_plugin_kestrel_vpn)?;
    Ok(KestrelVpn(handle))
}

pub struct KestrelVpn<R: Runtime>(PluginHandle<R>);

impl<R: Runtime> KestrelVpn<R> {
    pub fn connect(&self, payload: MobileConnectRequest) -> Result<MobileVpnStatusResponse> {
        self.0
            .run_mobile_plugin("connect", payload)
            .map_err(Into::into)
    }

    pub fn disconnect(&self) -> Result<MobileVpnStatusResponse> {
        self.0
            .run_mobile_plugin("disconnect", ())
            .map_err(Into::into)
    }
}
