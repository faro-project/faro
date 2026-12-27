//! Which screens KWin has, for the portal backend while it captures in KWin's
//! place: a monitor left out of the share is then noticed
//! ([`crate::portal::Outputs::Kwin`]).
//!
//! KWin says so to any program (`supportInformation`), also when it refuses
//! pictures. When it can't be found, isn't the system's, or gives a list that
//! can't be read, nothing is known, and nothing is said.

use std::path::PathBuf;

use super::client;
use super::proto::Screen;
use crate::gnome::{hash_of, Layout};
use crate::portal::proto::Output;

pub(crate) struct Screens {
    bus_address: Option<String>,
    kwin_programs: Vec<PathBuf>,
}

impl Screens {
    pub(crate) fn new(bus_address: Option<String>, kwin_programs: Vec<PathBuf>) -> Screens {
        Screens {
            bus_address,
            kwin_programs,
        }
    }

    pub(crate) async fn layout(&self) -> Result<Layout, String> {
        let ask = async {
            let conn = client::connect(self.bus_address.as_deref()).await?;
            let kwin = client::find(&conn, &self.kwin_programs).await?;
            client::screens(&conn, kwin.as_str()).await
        };
        let screens = ask.await.map_err(|e| e.to_string())?;
        Ok(Layout {
            outputs: screens.iter().map(output).collect(),
        })
    }
}

/// A screen goes by its connector (`DP-1`): KWin doesn't tell its maker and
/// serial number here. So one that is swapped for another on the same
/// connector is taken for it.
fn output(screen: &Screen) -> Output {
    Output {
        position: screen.position,
        size: Some(screen.size),
        monitors: std::iter::once(&screen.name)
            .chain(&screen.also)
            .map(|name| hash_of([name]))
            .collect(),
    }
}
