use std::path::PathBuf;

use anyhow::{Context, Result};
use directories::ProjectDirs;
use kestrel_core::Profile;
use tokio::fs;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct ProfileStore {
    file_path: PathBuf,
}

impl ProfileStore {
    pub fn default_location() -> Result<Self> {
        let proj = ProjectDirs::from("io", "kestrel", "KestrelVPN")
            .context("could not resolve platform config directory")?;
        let dir = proj.config_dir().to_path_buf();
        Ok(Self {
            file_path: dir.join("profiles.json"),
        })
    }

    pub fn new(file_path: PathBuf) -> Self {
        Self { file_path }
    }

    pub async fn load_all(&self) -> Result<Vec<Profile>> {
        if !self.file_path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&self.file_path).await?;
        let profiles: Vec<Profile> = serde_json::from_str(&raw)?;
        Ok(profiles)
    }

    pub async fn save_all(&self, profiles: &[Profile]) -> Result<()> {
        if let Some(parent) = self.file_path.parent() {
            fs::create_dir_all(parent).await?;
        }
        let serialized = serde_json::to_string_pretty(profiles)?;
        fs::write(&self.file_path, serialized).await?;
        Ok(())
    }

    pub async fn upsert(&self, profile: Profile) -> Result<Profile> {
        let mut profiles = self.load_all().await?;
        if let Some(existing) = profiles.iter_mut().find(|p| p.id == profile.id) {
            *existing = profile.clone();
        } else {
            profiles.push(profile.clone());
        }
        self.save_all(&profiles).await?;
        Ok(profile)
    }

    pub async fn delete(&self, profile_id: Uuid) -> Result<()> {
        let mut profiles = self.load_all().await?;
        profiles.retain(|p| p.id != profile_id);
        self.save_all(&profiles).await?;
        Ok(())
    }
}
