use serde::{Deserialize, Serialize};
use tauri::{
    plugin::{Builder, TauriPlugin},
    Manager, Runtime,
};

#[cfg(desktop)]
mod desktop;
#[cfg(mobile)]
mod mobile;

#[cfg(desktop)]
use desktop::KestrelVpn;
#[cfg(mobile)]
use mobile::KestrelVpn;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[cfg(mobile)]
    #[error(transparent)]
    PluginInvoke(#[from] tauri::plugin::mobile::PluginInvokeError),
    #[error("{0}")]
    Message(String),
}

impl Serialize for Error {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.to_string().as_ref())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileConnectRequest {
    pub config_json: String,
    pub split_mode: String,
    pub split_apps: Vec<String>,
    pub dns_servers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct MobileVpnStatusResponse {
    pub connected: bool,
    pub message: Option<String>,
}

#[tauri::command]
async fn connect<R: Runtime>(
    app: tauri::AppHandle<R>,
    payload: MobileConnectRequest,
) -> Result<MobileVpnStatusResponse> {
    app.kestrel_vpn().connect(payload)
}

#[tauri::command]
async fn disconnect<R: Runtime>(app: tauri::AppHandle<R>) -> Result<MobileVpnStatusResponse> {
    app.kestrel_vpn().disconnect()
}

pub trait KestrelVpnExt<R: Runtime> {
    fn kestrel_vpn(&self) -> &KestrelVpn<R>;
}

impl<R: Runtime, T: Manager<R>> KestrelVpnExt<R> for T {
    fn kestrel_vpn(&self) -> &KestrelVpn<R> {
        self.state::<KestrelVpn<R>>().inner()
    }
}

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("kestrel-vpn")
        .invoke_handler(tauri::generate_handler![connect, disconnect])
        .setup(|app, api| {
            #[cfg(mobile)]
            let handle = mobile::init(app, api)?;
            #[cfg(desktop)]
            let handle = desktop::init(app, api)?;
            app.manage(handle);
            Ok(())
        })
        .build()
}
