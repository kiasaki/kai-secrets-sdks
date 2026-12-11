Gem::Specification.new do |spec|
  spec.name = "myst-config"
  spec.version = "0.2.0"
  spec.summary = "Encrypted application configuration with API, S3, and local cache failover"
  spec.authors = ["Myst contributors"]
  spec.homepage = "https://github.com/kiasaki/kai-secrets-sdks"
  spec.required_ruby_version = ">= 3.2"
  spec.files = Dir.chdir(__dir__) { Dir["lib/**/*.rb", "README.md"] }
  spec.require_paths = ["lib"]
  spec.add_dependency "base64", "~> 0.3"
end
