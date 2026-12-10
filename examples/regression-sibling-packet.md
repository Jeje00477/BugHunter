# Sibling-analysis packet: discourse/discourse @ 9d919feab
_SECURITY: Reject unsafe upload file paths (#47111)_

## Fix touched 6 file(s)
- `lib/file_helper.rb`
- `lib/file_store/local_store.rb`
- `lib/tasks/uploads.rake`
- `spec/lib/file_helper_spec.rb`
- `spec/lib/file_store/local_store_spec.rb`
- `spec/tasks/uploads_spec.rb`

## Candidate sibling symbols (what the fix operated on)
`regenerate_missing_optimized`, `gather_uploads_for_all_sites`, `directories`, `contained_path`, `clean_up_uploads`, `inline_img_tags`, `backfill_shas`, `environment`, `path_has_dot_segments`, `nonempty_upload_file`

## Untouched call-sites to audit (A->B regression bets)
### `directories` — 25 site(s)
- `.pnpmfile.cjs:13:  // Delete entire contents of all node_modules directories`
- `.pnpmfile.cjs:14:  // But keep the directories themselves, in case they are volume mounts (e.g. in devcontainer)`
- `app/services/site_settings_task.rb:65:  def self.directories_to_check`
- `app/services/site_settings_task.rb:69:  def self.directories`
- `app/services/site_settings_task.rb:70:    directories = [Dir.pwd]`
- `app/services/site_settings_task.rb:71:    SiteSettingsTask.directories_to_check.each do |d|`
- `app/services/site_settings_task.rb:73:        directories << SiteSettingsTask.directory_path(d)`
- `app/services/site_settings_task.rb:76:    directories`
- `bin/lint:448:      parser.banner = "Usage: bin/lint [options] [files|directories...]"`
- `bin/qunit:63:          Usage: bin/qunit [options] [files|directories]`
- `bin/qunit:225:          abort "Error: #{path} is not a test directory. Pass frontend/discourse/tests, one of its subdirectories, or a plugin directory."`
- `bin/qunit:582:      Pass directories instead, e.g. bin/qunit frontend/discourse/tests/unit`
- `config/application.rb:128:    # Custom directories with classes and modules you want to be autoloadable.`
- `config/application.rb:133:    # `lib` directories under a service namespace hold supporting classes`
- `config/initializers/000-development_reload_warnings.rb:23:    # Skip a bunch of unnecessary directories to reduce the cost`
- `config/initializers/100-logster.rb:134:Logster.config.project_directories = [`
- `config/initializers/100-logster.rb:140:  Logster.config.project_directories << {`
- `frontend/discourse/app/static/markdown-it/features.js:7:      // directories are considered additional markdown "features" which`
- `lib/backup_restore/backup_file_handler.rb:121:      ensure_only_files_and_directories`
- `lib/backup_restore/backup_file_handler.rb:124:    def ensure_only_files_and_directories`
- `lib/backup_restore/uploads_restorer.rb:29:      upload_directories =`
- `lib/backup_restore/uploads_restorer.rb:34:      if upload_directories.count > 1`
- `lib/backup_restore/uploads_restorer.rb:41:      @tmp_uploads_path = upload_directories.first`
- `lib/compression/strategy.rb:20:          # only extract regular files and directories; skip symlinks,`
- `lib/freedom_patches/propshaft_patches.rb:39:      # relative paths so that we can serve assets from different subdirectories without needing`

### `contained_path` — 2 site(s)
- `lib/backup_restore/local_backup_store.rb:60:      FileHelper.contained_path(File.join(@base_directory, filename), @base_directory) ||`
- `lib/compression/strategy.rb:25:          next if !FileHelper.contained_path(entry_path, sanitized_dest_path)`

### `clean_up_uploads` — 10 site(s)
- `app/jobs/scheduled/clean_up_uploads.rb:10:      # Always remove invalid upload records regardless of clean_up_uploads setting.`
- `app/jobs/scheduled/clean_up_uploads.rb:20:      return unless SiteSetting.clean_up_uploads?`
- `app/services/custom_emoji/destroy.rb:39:    # The clean_up_uploads job removes the upload after it becomes unused.`
- `plugins/automation/lib/discourse_automation/scripts/remove_upload_markup_from_deleted_posts.rb:4:# This automation is intended to be used with clean_up_uploads job.`
- `plugins/automation/lib/discourse_automation/scripts/remove_upload_markup_from_deleted_posts.rb:5:# On the next clean_up_uploads job, uploads that are no longer referenced in any post will be deleted from the system.`
- `script/bulk_import/uploads_importer.rb:763:      SiteSetting.clean_up_uploads = false`
- `script/bulk_import/vanilla.rb:71:    # SiteSetting.clean_up_uploads = false`
- `script/bulk_import/vbulletin.rb:56:    # SiteSetting.clean_up_uploads = false`
- `script/bulk_import/vbulletin5.rb:66:    #SiteSetting.clean_up_uploads = false`
- `script/import_scripts/base.rb:85:      clean_up_uploads: false,`

### `environment` — 25 site(s)
- `app/helpers/application_helper.rb:16:  # This generated equivalent of Ember's config/environment.js is used`
- `app/helpers/application_helper.rb:19:  def discourse_config_environment(testing: false)`
- `app/helpers/application_helper.rb:23:      environment: Rails.env,`
- `app/helpers/application_helper.rb:43:      config[:environment] = "test"`
- `app/helpers/application_helper.rb:1206:      environment: Rails.env,`
- `app/helpers/application_helper.rb:1232:      # Allow controlling deprecation behavior in tests via environment variable`
- `app/jobs/base.rb:114:      # For test environment only`
- `app/jobs/base.rb:120:      # For test environment only`
- `app/views/layouts/application.html.erb:98:    <meta name="discourse/config/environment" content="<%=u discourse_config_environment %>" />`
- `app/views/qunit/qunit.html.erb:51:      <meta name="discourse/config/environment" content="<%=u discourse_config_environment(testing: true) %>" />`
- `bin/docker/boot_dev:13:  -e, --env       set environment variables`
- `bin/docker/boot_dev:14:      --env-file  pass in a file containing a list of environment variable assignments`
- `bin/docker/boot_dev:96:    # x86_64 environment - pull the latest image from dockerhub`
- `bin/notify_file_change:22:# 2. Add VIM_AUTOSPEC=1 to your environment`
- `bin/qunit:118:        opts.on("--rails-env ENV", "Rails environment (default: test) (env: RAILS_ENV)") do |env|`
- `bin/qunit:265:    check_dev_environment!`
- `bin/qunit:362:  def check_dev_environment!`
- `bin/qunit:364:      puts "[dry-run] skipping dev environment check"`
- `bin/qunit:371:      puts "\n? Dev environment not ready!\n"`
- `bin/qunit:411:    server_env = build_server_environment(@rails_port)`
- `bin/qunit:496:  def build_server_environment(server_port)`
- `bin/rake:6:    STDERR.puts "You are attempting to run migrations in your test environment and are not loading plugins, setting LOAD_PLUGINS to 1"`
- `config.ru:6:require ::File.expand_path('../config/environment',  __FILE__)`
- `config/application.rb:83:    # Settings in config/environments/* take precedence over those specified here.`
- `config/discourse.pill.sample:18:  # so we suck the environment out and set it up first`

## Hunt question (for Claude / you)
> Read the diff of this fix. For each untouched call-site above, decide: does it perform the SAME operation the fix corrected, is it missing the SAME guard, and can a real attacker reach it? Keep only sites that are all three; drop the rest with a one-line reason.