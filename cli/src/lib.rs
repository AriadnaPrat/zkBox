// 1. Declaración de módulos (uno por carpeta en src/)
pub mod data_storage;
pub mod env;
pub mod file;
pub mod group;
pub mod identity;
pub mod tui;

// 2. Re-exports útiles (opcional, para que quien use la crate
//    no tenga que escribir rutas largas tipo group::create_group::Group)
pub use group::GroupGen;
pub use identity::IdentityUser;
pub use tui::App;

// 3. Tipos/errores transversales a todo el proyecto
/* 
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("error de grupo: {0}")]
    GroupGen(#[from] group::GroupError),

    #[error("error de identidad: {0}")]
    Identity(#[from] identity::IdentityError),

    #[error("error de archivo: {0}")]
    File(#[from] file::FileError),

    #[error("error de entorno: {0}")]
    Env(#[from] env::EnvError),
}

// 4. Alias de Result, si te resulta cómodo usarlo en todo el crate
pub type Result<T> = std::result::Result<T, AppError>;*/