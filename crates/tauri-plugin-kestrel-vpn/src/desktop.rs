use serde::de::DeserializeOwned;
use tauri::{plugin::PluginApi, AppHandle, Runtime};

use crate::{MobileConnectRequest, MobileVpnStatusResponse, Result};

pub fn init<R: Runtime, C: DeserializeOwned>(
    app: &AppHandle<R>,
    _api: PluginApi<R, C>,
) -> Result<KestrelVpn<R>> {
    Ok(KestrelVpn(app.clone()))
}

pub struct KestrelVpn<R: Runtime>(AppHandle<R>);

impl<R: Runtime> KestrelVpn<R> {
    pub fn connect(&self, _payload: MobileConnectRequest) -> Result<MobileVpnStatusResponse> {
        Ok(MobileVpnStatusResponse {
            connected: false,
            message: Some("Desktop uses privileged kestrel-daemon directly.".to_string()),
        })
    }

    pub fn disconnect(&self) -> Result<MobileVpnStatusResponse> {
        Ok(MobileVpnStatusResponse {
            connected: false,
            message: None,
        })
    }
}
