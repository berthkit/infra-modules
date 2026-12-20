# Scaleway modules

Modules for Scaleway, one directory each: `scaleway/<name>/`, with the layout and rules of
`docs/conventions.md`. There is no module yet. The Scaleway provider is not in
`providers.lock.hcl` yet, so a module that needs it fails `init` until it is added.
