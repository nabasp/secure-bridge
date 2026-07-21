require "json"

package = JSON.parse(File.read(File.join(__dir__, "package.json")))

# CocoaPods spec for the React Native glue. Deliberately named differently from
# the `SecureBridge` host SDK pod it depends on, to avoid a name clash.
Pod::Spec.new do |s|
  s.name         = "SecureBridgeReactNative"
  s.version      = package["version"]
  s.summary      = package["description"]
  s.homepage     = package["homepage"]
  s.license      = package["license"]
  s.authors      = package["author"]

  s.platforms    = { :ios => min_ios_version_supported }
  s.source       = { :git => "https://github.com/nabasp/secure-bridge.git", :tag => "v#{s.version}" }

  s.source_files = "ios/**/*.{h,m,mm,swift}"
  s.swift_version = "5.9"

  # The Secure Bridge iOS host SDK (published to CocoaPods trunk). The in-repo
  # example app overrides this with the repo-root podspec via a :path in its Podfile.
  s.dependency "SecureBridge", "~> #{s.version}"

  install_modules_dependencies(s)
end
