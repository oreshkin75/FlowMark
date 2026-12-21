#![windows_subsystem = "windows"]
#[macro_use]
mod lang;
mod dscp;
mod model;
mod monitor;
mod policy;
mod ui;
use std::cell::RefCell;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{HSTRING, Interface, Result, w};
use winui3::{
    Microsoft::UI::Xaml::{Controls::*, Markup::XamlReader, *},
    bootstrap::*,
};
thread_local! {
    static APP: RefCell<Option<(Application,Window)>>=const{RefCell::new(None)};
}
fn info(s: &str) {
    if std::env::args().any(|s| s == "--smoke") {
        use std::io::Write;
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("smoke.log")
        {
            let _ = writeln!(file, "{s}");
        }
    }
}

use Markup::{IXamlMetadataProvider, IXamlMetadataProvider_Impl, IXamlType, XmlnsDefinition};
use XamlTypeInfo::XamlControlsXamlMetaDataProvider as Metadata;
use windows_core::{Array, IInspectable_Vtbl, Ref, imp::WeakRefCount, implement};
use winui3::{
    ChildClass, ChildClassImpl, Compose, CreateInstanceFn, Windows::UI::Xaml::Interop::TypeName,
};
#[implement(IApplicationOverrides, IXamlMetadataProvider)]
struct FlowApp;
impl ChildClass for FlowApp {
    type BaseType = Application;
    type FactoryInterface = IApplicationFactory;
    fn create_interface_fn(v: &IApplicationFactory_Vtbl) -> CreateInstanceFn {
        v.CreateInstance
    }
    fn identity_vtable(v: &mut FlowApp_Impl) -> &mut &'static IInspectable_Vtbl {
        &mut v.identity
    }
    fn ref_count(v: &FlowApp_Impl) -> &WeakRefCount {
        &v.count
    }
    fn into_outer(self) -> FlowApp_Impl {
        FlowApp::into_outer(self)
    }
}
impl ChildClassImpl for FlowApp_Impl {}
impl IXamlMetadataProvider_Impl for FlowApp_Impl {
    fn GetXamlType(&self, t: &TypeName) -> Result<IXamlType> {
        Metadata::new()?.GetXamlType(t)
    }
    fn GetXamlTypeByFullName(&self, t: &HSTRING) -> Result<IXamlType> {
        Metadata::new()?.GetXamlTypeByFullName(t)
    }
    fn GetXmlnsDefinitions(&self) -> Result<Array<XmlnsDefinition>> {
        Metadata::new()?.GetXmlnsDefinitions()
    }
}
impl IApplicationOverrides_Impl for FlowApp_Impl {
    fn OnLaunched(&self, _: Ref<LaunchActivatedEventArgs>) -> Result<()> {
        if let Err(e) = launch() {
            report(&tr_fmt!(
                "Could not create the window. {e:?}",
                "Не удалось создать окно. {e:?}"
            ));
            std::process::exit(2)
        }
        Ok(())
    }
}

fn start() -> Result<()> {
    info("init");
    let app = Compose::compose(FlowApp)?;
    info("composed");
    // The WinUI application object must outlive the event loop.
    std::mem::forget(app);
    Ok(())
}
fn title(window: &Window) -> Result<()> {
    window.SetTitle(&HSTRING::from(tr!(
        "FlowMark  ·  DSCP rules",
        "FlowMark  ·  Правила DSCP"
    )))
}
fn load_view() -> Result<FrameworkElement> {
    XamlReader::Load(&HSTRING::from(lang::markup(lang::russian())))?.cast()
}
fn launch() -> Result<()> {
    let app = Application::Current()?;
    let window = Window::new()?;
    title(&window)?;
    info("window");
    let styles = XamlControlsResources::new()?;
    info("styles");
    app.Resources()?
        .MergedDictionaries()?
        .Append(&styles.cast::<ResourceDictionary>()?)?;
    info("loaded");
    let root = load_view()?;
    info("root");
    window.SetContent(&root)?;
    ui::setup(root, &window)?;
    APP.with(|a| *a.borrow_mut() = Some((app, window.clone())));
    info(&format!(
        "policies {:?}, NLA {}",
        policy::load().map(|p| (p.rules.len(), p.locked.len())),
        dscp::inspect().is_ok_and(|s| s.enabled())
    ));
    info("ready");
    window.Activate()?;
    if std::env::args().any(|s| s == "--smoke") {
        window.Close()?;
    }
    Ok(())
}
fn report(msg: &str) {
    info(msg);
    if !std::env::args().any(|s| s == "--smoke") {
        unsafe {
            let _ = MessageBoxW(
                None,
                &HSTRING::from(msg),
                w!("FlowMark"),
                MB_OK | MB_ICONERROR,
            );
        }
    }
}
fn run() -> Result<()> {
    winui3::init_apartment(winui3::ApartmentType::SingleThreaded)?;
    info("STA");
    let _runtime = PackageDependency::initialize_version(WindowsAppSDKVersion::V1_8)
        .or_else(|_| PackageDependency::initialize_version(WindowsAppSDKVersion::V2))?;
    info("runtime");
    Application::Start(&ApplicationInitializationCallback::new(|_| {
        if let Err(e) = start() {
            report(&tr_fmt!(
                "Could not start WinUI 3. {e:?}",
                "Ошибка запуска WinUI 3. {e:?}"
            ));
            std::process::exit(1);
        }
        Ok(())
    }))
}

fn main() {
    lang::init();
    let mut args = std::env::args().skip(1);
    let command = args.next();
    if command.as_deref() == Some("--qos-nla") {
        let Some(previous) = args.next() else {
            std::process::exit(3)
        };
        let Some(next) = args.next() else {
            std::process::exit(3)
        };
        if args.next().is_some() {
            std::process::exit(3)
        }
        if let Err(e) = dscp::commit(&previous, &next) {
            report(&e);
            std::process::exit(4)
        }
        return;
    }
    if command.as_deref() == Some("--commit") {
        let Some(change) = args.next().and_then(|s| model::Change::decode(&s)) else {
            std::process::exit(3)
        };
        if let Err(e) = policy::commit(change) {
            report(&e);
            std::process::exit(4)
        }
        return;
    }
    if let Err(e) = run() {
        report(&tr_fmt!(
            "Check that Windows App Runtime 1.8 x64 is installed. {e:?}",
            "Проверьте установку Windows App Runtime 1.8 x64. {e:?}"
        ));
        std::process::exit(1)
    }
}
