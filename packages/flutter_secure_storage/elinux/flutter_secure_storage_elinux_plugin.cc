#include "include/flutter_secure_storage_elinux/flutter_secure_storage_elinux_plugin.h"

#include <flutter/encodable_value.h>
#include <flutter/method_channel.h>
#include <flutter/plugin_registrar.h>
#include <flutter/standard_method_codec.h>

#include <libsecret/secret.h>

#include <memory>
#include <optional>
#include <stdexcept>
#include <string>

namespace {

#ifndef APPLICATION_ID
#define APPLICATION_ID "dev.flutter.elinux"
#endif

constexpr char kChannelName[] = "plugins.it_nomads.com/flutter_secure_storage";

const SecretSchema kSecureStorageSchema = {
    "dev.flutter.plugins.flutter_secure_storage",
    SECRET_SCHEMA_NONE,
    {
        {"account", SECRET_SCHEMA_ATTRIBUTE_STRING},
        {"key", SECRET_SCHEMA_ATTRIBUTE_STRING},
        {nullptr, SECRET_SCHEMA_ATTRIBUTE_STRING},
    },
};

GHashTable* CreateAttributes(const std::string& account,
                             const std::optional<std::string>& key) {
  GHashTable* attributes =
      g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
  g_hash_table_insert(attributes, g_strdup("account"), g_strdup(account.c_str()));
  if (key.has_value()) {
    g_hash_table_insert(attributes, g_strdup("key"), g_strdup(key->c_str()));
  }
  return attributes;
}

bool GetStringArg(const flutter::EncodableMap* args,
                  const char* name,
                  std::string& out) {
  if (args == nullptr) {
    return false;
  }
  auto iter = args->find(flutter::EncodableValue(name));
  if (iter == args->end()) {
    return false;
  }
  if (const auto* value = std::get_if<std::string>(&iter->second)) {
    out = *value;
    return true;
  }
  return false;
}

class FlutterSecureStorageElinuxPlugin : public flutter::Plugin {
 public:
  static void RegisterWithRegistrar(flutter::PluginRegistrar* registrar) {
    auto plugin = std::make_unique<FlutterSecureStorageElinuxPlugin>();

    auto channel = std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
        registrar->messenger(), kChannelName,
        &flutter::StandardMethodCodec::GetInstance());

    channel->SetMethodCallHandler(
        [plugin_ptr = plugin.get()](const auto& call, auto result) {
          plugin_ptr->HandleMethodCall(call, std::move(result));
        });

    plugin->channel_ = std::move(channel);
    registrar->AddPlugin(std::move(plugin));
  }

  FlutterSecureStorageElinuxPlugin() {
    account_ = std::string(APPLICATION_ID) + ".secureStorage";
    label_ = std::string(APPLICATION_ID) + "/FlutterSecureStorage";
  }

  ~FlutterSecureStorageElinuxPlugin() override = default;

 private:
  void HandleMethodCall(
      const flutter::MethodCall<flutter::EncodableValue>& method_call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
    const auto* args = std::get_if<flutter::EncodableMap>(method_call.arguments());
    const std::string& method = method_call.method_name();

    try {
      if (method == "write") {
        std::string key;
        std::string value;
        if (!GetStringArg(args, "key", key) || !GetStringArg(args, "value", value)) {
          result->Error("Bad arguments", "Key or value was null");
          return;
        }
        Write(key, value);
        result->Success();
        return;
      }

      if (method == "read") {
        std::string key;
        if (!GetStringArg(args, "key", key)) {
          result->Error("Bad arguments", "Key is null");
          return;
        }
        const std::optional<std::string> value = Read(key);
        if (!value.has_value()) {
          result->Success(flutter::EncodableValue());
          return;
        }
        result->Success(flutter::EncodableValue(*value));
        return;
      }

      if (method == "readAll") {
        result->Success(flutter::EncodableValue(ReadAll()));
        return;
      }

      if (method == "delete") {
        std::string key;
        if (!GetStringArg(args, "key", key)) {
          result->Error("Bad arguments", "Key is null");
          return;
        }
        Delete(key);
        result->Success();
        return;
      }

      if (method == "deleteAll") {
        DeleteAll();
        result->Success();
        return;
      }

      if (method == "containsKey") {
        std::string key;
        if (!GetStringArg(args, "key", key)) {
          result->Error("Bad arguments", "Key is null");
          return;
        }
        result->Success(flutter::EncodableValue(ContainsKey(key)));
        return;
      }

      result->NotImplemented();
    } catch (const std::exception& e) {
      result->Error("Libsecret error", e.what());
    }
  }

  void Write(const std::string& key, const std::string& value) {
    GError* error = nullptr;
    GHashTable* attributes = CreateAttributes(account_, key);

    const gboolean success = secret_password_storev_sync(
        &kSecureStorageSchema, attributes, nullptr, label_.c_str(), value.c_str(),
        nullptr, &error);

    g_hash_table_destroy(attributes);

    if (!success || error != nullptr) {
      std::string message = error != nullptr ? error->message : "Unknown write failure";
      if (error != nullptr) {
        g_error_free(error);
      }
      throw std::runtime_error(message);
    }
  }

  std::optional<std::string> Read(const std::string& key) {
    GError* error = nullptr;
    GHashTable* attributes = CreateAttributes(account_, key);

    gchar* secret =
        secret_password_lookupv_sync(&kSecureStorageSchema, attributes, nullptr, &error);

    g_hash_table_destroy(attributes);

    if (error != nullptr) {
      const std::string message(error->message);
      g_error_free(error);
      throw std::runtime_error(message);
    }

    if (secret == nullptr) {
      return std::nullopt;
    }

    std::string value(secret);
    secret_password_free(secret);
    return value;
  }

  flutter::EncodableMap ReadAll() {
    flutter::EncodableMap output;

    GError* error = nullptr;
    GHashTable* attributes = CreateAttributes(account_, std::nullopt);

    SecretService* service =
        secret_service_get_sync(SECRET_SERVICE_LOAD_COLLECTIONS, nullptr, &error);
    if (error != nullptr || service == nullptr) {
      g_hash_table_destroy(attributes);
      const std::string message =
          error != nullptr ? error->message : "Unable to open secret service";
      if (error != nullptr) {
        g_error_free(error);
      }
      throw std::runtime_error(message);
    }

    GList* items = secret_service_search_sync(
        service, &kSecureStorageSchema, attributes,
        static_cast<SecretSearchFlags>(SECRET_SEARCH_ALL | SECRET_SEARCH_UNLOCK |
                                       SECRET_SEARCH_LOAD_SECRETS),
        nullptr, &error);

    g_hash_table_destroy(attributes);

    if (error != nullptr) {
      const std::string message(error->message);
      g_error_free(error);
      g_object_unref(service);
      throw std::runtime_error(message);
    }

    for (GList* item = items; item != nullptr; item = item->next) {
      auto* retrievable = SECRET_RETRIEVABLE(item->data);
      if (retrievable == nullptr) {
        continue;
      }

      GHashTable* item_attributes = secret_retrievable_get_attributes(retrievable);
      SecretValue* secret_value =
          secret_retrievable_retrieve_secret_sync(retrievable, nullptr, nullptr);

      const gchar* key = nullptr;
      if (item_attributes != nullptr) {
        key = static_cast<const gchar*>(g_hash_table_lookup(item_attributes, "key"));
      }

      if (key != nullptr && secret_value != nullptr) {
        const gchar* value = secret_value_get_text(secret_value);
        output[flutter::EncodableValue(std::string(key))] =
            flutter::EncodableValue(std::string(value == nullptr ? "" : value));
      }

      if (secret_value != nullptr) {
        secret_value_unref(secret_value);
      }
      if (item_attributes != nullptr) {
        g_hash_table_unref(item_attributes);
      }
    }

    if (items != nullptr) {
      g_list_free_full(items, g_object_unref);
    }
    g_object_unref(service);

    return output;
  }

  void Delete(const std::string& key) {
    GError* error = nullptr;
    GHashTable* attributes = CreateAttributes(account_, key);

    const gboolean success =
        secret_password_clearv_sync(&kSecureStorageSchema, attributes, nullptr, &error);

    g_hash_table_destroy(attributes);

    if (!success && error != nullptr) {
      const std::string message(error->message);
      g_error_free(error);
      throw std::runtime_error(message);
    }
    if (error != nullptr) {
      g_error_free(error);
    }
  }

  void DeleteAll() {
    GError* error = nullptr;
    GHashTable* attributes = CreateAttributes(account_, std::nullopt);

    const gboolean success =
        secret_password_clearv_sync(&kSecureStorageSchema, attributes, nullptr, &error);

    g_hash_table_destroy(attributes);

    if (!success && error != nullptr) {
      const std::string message(error->message);
      g_error_free(error);
      throw std::runtime_error(message);
    }
    if (error != nullptr) {
      g_error_free(error);
    }
  }

  bool ContainsKey(const std::string& key) {
    return Read(key).has_value();
  }

  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;
  std::string account_;
  std::string label_;
};

}  // namespace

void FlutterSecureStorageElinuxPluginRegisterWithRegistrar(
    FlutterDesktopPluginRegistrarRef registrar) {
  FlutterSecureStorageElinuxPlugin::RegisterWithRegistrar(
      flutter::PluginRegistrarManager::GetInstance()
          ->GetRegistrar<flutter::PluginRegistrar>(registrar));
}
