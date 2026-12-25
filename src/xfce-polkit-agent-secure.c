/*
 * xfce-polkit-agent-secure — native Xfce 4 Polkit authentication agent
 * with a Windows/UAC-style secure desktop: the whole screen is replaced
 * by a blurred, dimmed snapshot of the desktop, input is grabbed, and a
 * single centred password card is shown.
 *
 * Built only on the stack Xfce itself uses: GTK 3, libxfce4ui and
 * libpolkit-agent-1 (the same library xfce-polkit / mate-polkit use).
 * No Zenity, KDialog, Python or other third-party prompt tools.
 *
 * Usage:
 *   xfce-polkit-agent-secure            run as Polkit authentication agent
 *   xfce-polkit-agent-secure --test     show the prompt standalone
 *                                       (password: $XFCE_SECURE_PROMPT_TEST_PASSWORD or "test")
 *   xfce-polkit-agent-secure --version
 */
/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details (LICENSE file).
 */
#define GDK_DISABLE_DEPRECATION_WARNINGS 1
#include <glib.h>
#include <glib/gi18n.h>
#include <gtk/gtk.h>
#include <gdk/gdk.h>
#define POLKIT_AGENT_I_KNOW_API_IS_SUBJECT_TO_CHANGE 1
#include <polkitagent/polkitagent.h>
#include <glib-unix.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SECURE_TYPE_LISTENER (secure_listener_get_type ())
G_DECLARE_FINAL_TYPE (SecureListener, secure_listener, SECURE, LISTENER, PolkitAgentListener)

typedef struct
{
  /* widgets (valid while the secure desktop is up) */
  GtkWidget *window;
  GtkWidget *entry;
  GtkWidget *prompt_label;
  GtkWidget *user_label;
  GtkWidget *error_label;
  GtkWidget *info_label;
  GtkWidget *caps_label;
  GtkWidget *auth_button;
  GtkWidget *cancel_button;
  gboolean   grabbed;
  gint       grab_attempts;

  /* current request */
  PolkitAgentSession *session;      /* polkit mode only */
  GTask              *task;         /* polkit mode only */
  gchar              *message;      /* polkit message */
  gchar              *icon_name;
  gchar              *username;
  gchar              *pending_error;
  gchar              *pending_info;

  /* standalone --test mode */
  gboolean test_mode;
  gchar   *test_password;
} AuthUI;

struct _SecureListener
{
  PolkitAgentListener parent_instance;
  AuthUI              ui;
};

G_DEFINE_TYPE (SecureListener, secure_listener, POLKIT_AGENT_TYPE_LISTENER);

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

static gchar *
escape (const gchar *s)
{
  return s ? g_markup_escape_text (s, -1) : g_strdup ("");
}

static void
set_markup_label (GtkWidget *label, const gchar *text)
{
  gchar *esc = escape (text);
  gtk_label_set_markup (GTK_LABEL (label), esc);
  g_free (esc);
}

static GdkPixbuf *
blur_and_darken (GdkPixbuf *src, gint width, gint height)
{
  /* Cheap frosted-glass blur: shrink hard, grow back smooth, twice.
   * Then darken so the centred card pops like on UAC's secure desktop. */
  GdkPixbuf *small = gdk_pixbuf_scale_simple (src, MAX (1, width / 10),
                                              MAX (1, height / 10),
                                              GDK_INTERP_BILINEAR);
  GdkPixbuf *mid = gdk_pixbuf_scale_simple (small, width, height,
                                            GDK_INTERP_BILINEAR);
  g_object_unref (small);
  GdkPixbuf *small2 = gdk_pixbuf_scale_simple (mid, MAX (1, width / 3),
                                               MAX (1, height / 3),
                                               GDK_INTERP_BILINEAR);
  GdkPixbuf *blurred = gdk_pixbuf_scale_simple (small2, width, height,
                                                GDK_INTERP_BILINEAR);
  g_object_unref (mid);
  g_object_unref (small2);

  cairo_surface_t *surf = gdk_cairo_surface_create_from_pixbuf (blurred, 0, NULL);
  cairo_t *cr = cairo_create (surf);
  cairo_set_source_rgba (cr, 0.0, 0.0, 0.0, 0.40);
  cairo_rectangle (cr, 0, 0, width, height);
  cairo_fill (cr);
  cairo_destroy (cr);
  GdkPixbuf *out = gdk_pixbuf_get_from_surface (surf, 0, 0, width, height);
  cairo_surface_destroy (surf);
  g_object_unref (blurred);
  return out;
}

static GdkPixbuf *
desktop_snapshot (gint *width, gint *height, const gchar *dump_path)
{
  GdkScreen *screen = gdk_screen_get_default ();
  gint x = 0, y = 0;
  GdkDevice *device = gdk_seat_get_pointer (gdk_display_get_default_seat (gdk_display_get_default ()));
  if (device)
    gdk_device_get_position (device, NULL, &x, &y);
  gint mon = gdk_screen_get_monitor_at_point (screen, x, y);
  GdkRectangle geo;
  gdk_screen_get_monitor_geometry (screen, mon, &geo);

  GdkPixbuf *shot = gdk_pixbuf_get_from_window (gdk_screen_get_root_window (screen),
                                                geo.x, geo.y, geo.width, geo.height);
  if (!shot) /* fallback: plain dark backdrop */
    shot = gdk_pixbuf_new (GDK_COLORSPACE_RGB, FALSE, 8, 32, 32);

  GdkPixbuf *blurred = blur_and_darken (shot, geo.width, geo.height);
  g_object_unref (shot);
  if (dump_path)
    gdk_pixbuf_save (blurred, dump_path, "png", NULL, NULL);
  *width = geo.width;
  *height = geo.height;
  return blurred;
}

/* ------------------------------------------------------------------ */
/* secure-desktop window                                               */
/* ------------------------------------------------------------------ */

static void teardown_ui (AuthUI *ui);

static void
submit_password (GtkWidget *widget, gpointer user_data)
{
  AuthUI *ui = user_data;
  const gchar *text = gtk_entry_get_text (GTK_ENTRY (ui->entry));

  if (ui->test_mode)
    {
      if (g_strcmp0 (text, ui->test_password) == 0)
        {
          g_print ("AUTH OK\n");
          teardown_ui (ui);
          gtk_main_quit ();
        }
      else
        {
          set_markup_label (ui->error_label, "Sorry, that password was incorrect (test mode).");
          gtk_entry_set_text (GTK_ENTRY (ui->entry), "");
          gtk_widget_grab_focus (ui->entry);
        }
      return;
    }

  if (!ui->session)
    return;
  gchar *answer = g_strdup (text);
  polkit_agent_session_response (ui->session, answer);
  g_free (answer);
  /* wait for the next request / error / completion */
  gtk_entry_set_text (GTK_ENTRY (ui->entry), "");
  gtk_widget_set_sensitive (ui->entry, FALSE);
  gtk_widget_set_sensitive (ui->auth_button, FALSE);
  gtk_widget_set_sensitive (ui->cancel_button, FALSE);
}

static void cancel_auth (AuthUI *ui);

static void
cancel_clicked (GtkWidget *widget, gpointer user_data)
{
  cancel_auth (user_data);
}

static gboolean
window_key_press (GtkWidget *widget, GdkEventKey *event, gpointer user_data)
{
  AuthUI *ui = user_data;
  if (event->keyval == GDK_KEY_Escape)
    {
      cancel_auth (ui);
      return TRUE;
    }
  /* Caps Lock indicator (state reflects modifiers at key time) */
  if (ui->caps_label)
    gtk_widget_set_visible (ui->caps_label,
                            (event->state & GDK_LOCK_MASK) != 0);
  return FALSE;
}

static gboolean
grab_retry (gpointer user_data)
{
  AuthUI *ui = user_data;
  if (!ui->window || ui->grabbed || ++ui->grab_attempts > 100)
    return G_SOURCE_REMOVE;
  GdkWindow *gdkwin = gtk_widget_get_window (ui->window);
  if (!gdkwin || (gdk_window_get_state (gdkwin) & GDK_WINDOW_STATE_WITHDRAWN))
    return G_SOURCE_CONTINUE;
  gint kbd = gdk_keyboard_grab (gdkwin, FALSE, GDK_CURRENT_TIME);
  gint ptr = gdk_pointer_grab (gdkwin, FALSE, 0, NULL, NULL, GDK_CURRENT_TIME);
  ui->grabbed = (kbd == GDK_GRAB_SUCCESS && ptr == GDK_GRAB_SUCCESS);
  g_debug ("secure desktop grab try %d: keyboard=%d pointer=%d (SUCCESS=%d)",
           ui->grab_attempts, kbd, ptr, GDK_GRAB_SUCCESS);
  return ui->grabbed ? G_SOURCE_REMOVE : G_SOURCE_CONTINUE;
}

static void
grab_on_map (GtkWidget *widget, gpointer user_data)
{
  (void) widget;
  g_timeout_add (50, grab_retry, user_data);
}

static void
build_ui (AuthUI *ui, const gchar *prompt_text, gboolean echo)
{
  const gchar *dump = ui->test_mode ? "xfce-admin-prompt-blur.png" : NULL;
  gint mon_w = 0, mon_h = 0;
  GdkPixbuf *backdrop = desktop_snapshot (&mon_w, &mon_h, dump);

  GtkWidget *window = gtk_window_new (GTK_WINDOW_TOPLEVEL);
  gtk_window_set_title (GTK_WINDOW (window), _("Authentication Required"));
  gtk_window_set_type_hint (GTK_WINDOW (window), GDK_WINDOW_TYPE_HINT_DIALOG);
  gtk_window_set_decorated (GTK_WINDOW (window), FALSE);
  gtk_window_set_resizable (GTK_WINDOW (window), FALSE);
  gtk_window_set_modal (GTK_WINDOW (window), TRUE);
  gtk_window_set_keep_above (GTK_WINDOW (window), TRUE);
  gtk_window_stick (GTK_WINDOW (window));
  gtk_window_set_skip_taskbar_hint (GTK_WINDOW (window), TRUE);
  gtk_window_set_skip_pager_hint (GTK_WINDOW (window), TRUE);

  GtkWidget *overlay = gtk_overlay_new ();
  GtkWidget *bg = gtk_image_new_from_pixbuf (backdrop);
  g_object_unref (backdrop);
  gtk_widget_set_hexpand (bg, TRUE);
  gtk_widget_set_vexpand (bg, TRUE);
  gtk_container_add (GTK_CONTAINER (overlay), bg);

  /* --- centred card --- */
  GtkWidget *card = gtk_frame_new (NULL);
  gtk_widget_set_halign (card, GTK_ALIGN_CENTER);
  gtk_widget_set_valign (card, GTK_ALIGN_CENTER);
  gtk_widget_set_size_request (card, 470, -1);
  gtk_style_context_add_class (gtk_widget_get_style_context (card), "secure-card");
  gtk_overlay_add_overlay (GTK_OVERLAY (overlay), card);

  GtkWidget *box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 12);
  gtk_widget_set_margin_start (box, 20);
  gtk_widget_set_margin_end (box, 20);
  gtk_widget_set_margin_top (box, 18);
  gtk_widget_set_margin_bottom (box, 16);
  gtk_container_add (GTK_CONTAINER (card), box);

  /* header: icon + title + polkit message */
  GtkWidget *header = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 14);
  gtk_box_pack_start (GTK_BOX (box), header, FALSE, FALSE, 0);

  GtkWidget *icon = gtk_image_new_from_icon_name (
      ui->icon_name ? ui->icon_name : "dialog-password", GTK_ICON_SIZE_DIALOG);
  gtk_image_set_pixel_size (GTK_IMAGE (icon), 48);
  gtk_widget_set_valign (icon, GTK_ALIGN_START);
  gtk_box_pack_start (GTK_BOX (header), icon, FALSE, FALSE, 0);

  GtkWidget *htexts = gtk_box_new (GTK_ORIENTATION_VERTICAL, 4);
  gtk_box_pack_start (GTK_BOX (header), htexts, TRUE, TRUE, 0);

  GtkWidget *title = gtk_label_new (NULL);
  gchar *tmarkup = g_markup_printf_escaped ("<span size='large'><b>%s</b></span>",
                                            _("Authentication Required"));
  gtk_label_set_markup (GTK_LABEL (title), tmarkup);
  g_free (tmarkup);
  gtk_label_set_xalign (GTK_LABEL (title), 0.0);
  gtk_box_pack_start (GTK_BOX (htexts), title, FALSE, FALSE, 0);

  GtkWidget *msg = gtk_label_new (NULL);
  set_markup_label (msg, ui->message ? ui->message
                                     : _("An application is attempting to perform an action that requires authentication."));
  gtk_label_set_line_wrap (GTK_LABEL (msg), TRUE);
  gtk_label_set_xalign (GTK_LABEL (msg), 0.0);
  gtk_box_pack_start (GTK_BOX (htexts), msg, FALSE, FALSE, 0);

  gtk_box_pack_start (GTK_BOX (box), gtk_separator_new (GTK_ORIENTATION_HORIZONTAL),
                      FALSE, FALSE, 0);

  /* user + password grid */
  GtkWidget *grid = gtk_grid_new ();
  gtk_grid_set_row_spacing (GTK_GRID (grid), 8);
  gtk_grid_set_column_spacing (GTK_GRID (grid), 10);
  gtk_box_pack_start (GTK_BOX (box), grid, FALSE, FALSE, 0);

  GtkWidget *user_caption = gtk_label_new (_("User:"));
  gtk_label_set_xalign (GTK_LABEL (user_caption), 1.0);
  gtk_grid_attach (GTK_GRID (grid), user_caption, 0, 0, 1, 1);

  ui->user_label = gtk_label_new (ui->username ? ui->username : g_get_user_name ());
  gtk_label_set_xalign (GTK_LABEL (ui->user_label), 0.0);
  gtk_grid_attach (GTK_GRID (grid), ui->user_label, 1, 0, 1, 1);

  ui->prompt_label = gtk_label_new (_("Password:"));
  gtk_label_set_xalign (GTK_LABEL (ui->prompt_label), 1.0);
  gtk_grid_attach (GTK_GRID (grid), ui->prompt_label, 0, 1, 1, 1);

  ui->entry = gtk_entry_new ();
  gtk_entry_set_visibility (GTK_ENTRY (ui->entry), echo);
  if (!echo)
    gtk_entry_set_invisible_char (GTK_ENTRY (ui->entry), 0x25CF);
  gtk_entry_set_placeholder_text (GTK_ENTRY (ui->entry), _("Enter password"));
  gtk_widget_set_hexpand (ui->entry, TRUE);
  g_signal_connect (ui->entry, "activate", G_CALLBACK (submit_password), ui);
  gtk_grid_attach (GTK_GRID (grid), ui->entry, 1, 1, 1, 1);

  /* error / info / caps-lock lines */
  ui->error_label = gtk_label_new (NULL);
  gtk_label_set_line_wrap (GTK_LABEL (ui->error_label), TRUE);
  gtk_label_set_xalign (GTK_LABEL (ui->error_label), 0.0);
  gtk_box_pack_start (GTK_BOX (box), ui->error_label, FALSE, FALSE, 0);

  ui->info_label = gtk_label_new (NULL);
  gtk_label_set_line_wrap (GTK_LABEL (ui->info_label), TRUE);
  gtk_label_set_xalign (GTK_LABEL (ui->info_label), 0.0);
  gtk_box_pack_start (GTK_BOX (box), ui->info_label, FALSE, FALSE, 0);

  ui->caps_label = gtk_label_new (_("Caps Lock is on"));
  gtk_label_set_xalign (GTK_LABEL (ui->caps_label), 0.0);
  gtk_widget_set_visible (ui->caps_label, FALSE);
  gtk_box_pack_start (GTK_BOX (box), ui->caps_label, FALSE, FALSE, 0);

  /* buttons */
  GtkWidget *buttons = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 8);
  gtk_box_set_homogeneous (GTK_BOX (buttons), FALSE);
  gtk_box_pack_start (GTK_BOX (box), buttons, FALSE, FALSE, 0);

  ui->auth_button = gtk_button_new_with_mnemonic (_("_Authenticate"));
  gtk_style_context_add_class (gtk_widget_get_style_context (ui->auth_button),
                               "suggested-action");
  gtk_widget_set_can_default (ui->auth_button, TRUE);
  gtk_window_set_default (GTK_WINDOW (window), GTK_WIDGET (ui->auth_button));
  gtk_box_pack_end (GTK_BOX (buttons), ui->auth_button, FALSE, FALSE, 0);
  g_signal_connect (ui->auth_button, "clicked", G_CALLBACK (submit_password), ui);

  ui->cancel_button = gtk_button_new_with_mnemonic (_("_Cancel"));
  gtk_box_pack_end (GTK_BOX (buttons), ui->cancel_button, FALSE, FALSE, 0);
  g_signal_connect (ui->cancel_button, "clicked", G_CALLBACK (cancel_clicked), ui);

  gtk_container_add (GTK_CONTAINER (window), overlay);
  g_signal_connect (window, "key-press-event", G_CALLBACK (window_key_press), ui);
  g_signal_connect (window, "map", G_CALLBACK (grab_on_map), ui);
  g_signal_connect_swapped (window, "delete-event",
                            G_CALLBACK (cancel_clicked), ui);

  /* XFCE theme card styling: opaque theme background + foreground */
  GdkRGBA card_bg = { 0.18, 0.18, 0.18, 1.0 }, card_fg = { 0.95, 0.95, 0.95, 1.0 };
  GtkStyleContext *card_ctx = gtk_widget_get_style_context (card);
  gtk_style_context_lookup_color (card_ctx, "theme_bg_color", &card_bg);
  gtk_style_context_lookup_color (card_ctx, "theme_fg_color", &card_fg);
  gchar *css_text = g_strdup_printf (
      ".secure-card { background-color: rgba(%g,%g,%g,%g); color: rgba(%g,%g,%g,%g);"
      " border-radius: 10px; box-shadow: 0 8px 32px rgba(0,0,0,0.45); }",
      card_bg.red * 255, card_bg.green * 255, card_bg.blue * 255, card_bg.alpha,
      card_fg.red * 255, card_fg.green * 255, card_fg.blue * 255, card_fg.alpha);
  GtkCssProvider *css = gtk_css_provider_new ();
  gtk_css_provider_load_from_data (css, css_text, -1, NULL);
  g_free (css_text);
  gtk_style_context_add_provider_for_screen (gdk_screen_get_default (),
      GTK_STYLE_PROVIDER (css), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
  g_object_unref (css);

  /* first prompt text + any buffered messages */
  if (prompt_text)
    gtk_label_set_text (GTK_LABEL (ui->prompt_label), prompt_text);
  if (ui->pending_error)
    {
      set_markup_label (ui->error_label, ui->pending_error);
      g_clear_pointer (&ui->pending_error, g_free);
    }
  if (ui->pending_info)
    {
      set_markup_label (ui->info_label, ui->pending_info);
      g_clear_pointer (&ui->pending_info, g_free);
    }

  gtk_window_fullscreen (GTK_WINDOW (window));
  gtk_widget_show_all (window);
  gtk_widget_hide (ui->caps_label);
  ui->window = window;

  /* Secure-desktop input grab deferred to the "map" signal below
   * (grabbing an unmapped window fails with GDK_GRAB_NOT_VIEWABLE). */

  gtk_widget_grab_focus (ui->entry);
}

static void
teardown_ui (AuthUI *ui)
{
  if (ui->grabbed)
    {
      gdk_keyboard_ungrab (GDK_CURRENT_TIME);
      gdk_pointer_ungrab (GDK_CURRENT_TIME);
      ui->grabbed = FALSE;
      ui->grab_attempts = 0;
    }
  if (!ui->window)
    return;
  g_signal_handlers_disconnect_by_func (ui->window, window_key_press, ui);
  gtk_widget_destroy (ui->window);
  ui->window = ui->entry = ui->prompt_label = ui->user_label = NULL;
  ui->error_label = ui->info_label = ui->caps_label = NULL;
  ui->auth_button = ui->cancel_button = NULL;
}

/* ------------------------------------------------------------------ */
/* polkit session wiring                                               */
/* ------------------------------------------------------------------ */

static void
finish_task (AuthUI *ui, gboolean gained, const gchar *error_message)
{
  if (!ui->task)
    return;
  GTask *task = ui->task;
  ui->task = NULL;
  if (gained)
    g_task_return_boolean (task, TRUE);
  else
    g_task_return_new_error (task, POLKIT_ERROR, POLKIT_ERROR_FAILED,
                             "%s", error_message ? error_message : "Authentication failed");
  g_object_unref (task);
  if (ui->session)
    {
      g_object_unref (ui->session);
      ui->session = NULL;
    }
  g_clear_pointer (&ui->message, g_free);
  g_clear_pointer (&ui->icon_name, g_free);
  g_clear_pointer (&ui->username, g_free);
}

static void
cancel_auth (AuthUI *ui)
{
  if (ui->test_mode)
    {
      g_print ("CANCELLED\n");
      teardown_ui (ui);
      gtk_main_quit ();
      return;
    }
  if (ui->session)
    polkit_agent_session_cancel (ui->session);
  teardown_ui (ui);
  finish_task (ui, FALSE, "Authentication cancelled by user");
}

static void
on_session_request (PolkitAgentSession *session,
                    const gchar *text, gboolean echo,
                    gpointer user_data)
{
  AuthUI *ui = user_data;
  if (!ui->window)
    {
      build_ui (ui, text, echo);
      return;
    }
  gtk_label_set_text (GTK_LABEL (ui->prompt_label), text);
  gtk_entry_set_visibility (GTK_ENTRY (ui->entry), echo);
  if (!echo)
    gtk_entry_set_invisible_char (GTK_ENTRY (ui->entry), 0x25CF);
  gtk_entry_set_text (GTK_ENTRY (ui->entry), "");
  gtk_widget_set_sensitive (ui->entry, TRUE);
  gtk_widget_set_sensitive (ui->auth_button, TRUE);
  gtk_widget_set_sensitive (ui->cancel_button, TRUE);
  gtk_widget_grab_focus (ui->entry);
}

static void
on_session_show_error (PolkitAgentSession *session, const gchar *text,
                       gpointer user_data)
{
  AuthUI *ui = user_data;
  if (!ui->window)
    {
      g_clear_pointer (&ui->pending_error, g_free);
      ui->pending_error = g_strdup (text);
      return;
    }
  set_markup_label (ui->error_label, text);
  gtk_entry_set_text (GTK_ENTRY (ui->entry), "");
  gtk_widget_set_sensitive (ui->entry, TRUE);
  gtk_widget_set_sensitive (ui->auth_button, TRUE);
  gtk_widget_set_sensitive (ui->cancel_button, TRUE);
  gtk_widget_grab_focus (ui->entry);
}

static void
on_session_show_info (PolkitAgentSession *session, const gchar *text,
                      gpointer user_data)
{
  AuthUI *ui = user_data;
  if (!ui->window)
    {
      g_clear_pointer (&ui->pending_info, g_free);
      ui->pending_info = g_strdup (text);
      return;
    }
  set_markup_label (ui->info_label, text);
}

static void
on_session_completed (PolkitAgentSession *session, gboolean gained,
                      gpointer user_data)
{
  AuthUI *ui = user_data;
  teardown_ui (ui);
  finish_task (ui, gained, gained ? NULL : "Authentication failed");
}

static void
on_task_cancelled (GCancellable *cancellable, gpointer user_data)
{
  AuthUI *ui = user_data;
  if (ui->session)
    polkit_agent_session_cancel (ui->session);
  teardown_ui (ui);
  finish_task (ui, FALSE, "Authentication cancelled");
}

/* ------------------------------------------------------------------ */
/* listener vfuncs                                                     */
/* ------------------------------------------------------------------ */

static void
secure_listener_initiate_authentication (PolkitAgentListener *listener,
                                         const gchar *action_id,
                                         const gchar *message,
                                         const gchar *icon_name,
                                         PolkitDetails *details,
                                         const gchar *cookie,
                                         GList *identities,
                                         GCancellable *cancellable,
                                         GAsyncReadyCallback callback,
                                         gpointer user_data)
{
  SecureListener *self = SECURE_LISTENER (listener);
  AuthUI *ui = &self->ui;
  (void) action_id; (void) details;

  GTask *task = g_task_new (listener, cancellable, callback, user_data);
  if (ui->task || ui->window)
    {
      g_task_return_new_error (task, POLKIT_ERROR, POLKIT_ERROR_FAILED,
                               "Another authentication is already in progress");
      g_object_unref (task);
      return;
    }

  /* pick the first unix-user identity, else the first identity */
  PolkitIdentity *identity = NULL;
  for (GList *l = identities; l; l = l->next)
    if (POLKIT_IS_UNIX_USER (l->data))
      {
        identity = l->data;
        break;
      }
  if (!identity && identities)
    identity = identities->data;
  if (!identity)
    {
      g_task_return_new_error (task, POLKIT_ERROR, POLKIT_ERROR_FAILED,
                               "No identity to authenticate");
      g_object_unref (task);
      return;
    }

  ui->username = NULL;
  if (POLKIT_IS_UNIX_USER (identity))
    {
      const gchar *name = polkit_unix_user_get_name (POLKIT_UNIX_USER (identity));
      if (name)
        ui->username = g_strdup (name);
    }
  if (!ui->username)
    {
      struct passwd *pw = getpwuid (getuid ());
      ui->username = g_strdup (pw ? pw->pw_name : g_get_user_name ());
    }
  ui->message = g_strdup (message);
  ui->icon_name = g_strdup (icon_name);

  ui->session = polkit_agent_session_new (identity, cookie);
  g_signal_connect (ui->session, "request", G_CALLBACK (on_session_request), ui);
  g_signal_connect (ui->session, "show-error", G_CALLBACK (on_session_show_error), ui);
  g_signal_connect (ui->session, "show-info", G_CALLBACK (on_session_show_info), ui);
  g_signal_connect (ui->session, "completed", G_CALLBACK (on_session_completed), ui);
  if (cancellable)
    g_cancellable_connect (cancellable, G_CALLBACK (on_task_cancelled), ui, NULL);

  ui->task = task; /* owned by ui until finish_task() */
  polkit_agent_session_initiate (ui->session);
}

static gboolean
secure_listener_initiate_authentication_finish (PolkitAgentListener *listener,
                                                GAsyncResult *res,
                                                GError **error)
{
  (void) listener;
  return g_task_propagate_boolean (G_TASK (res), error);
}

static void
secure_listener_class_init (SecureListenerClass *klass)
{
  PolkitAgentListenerClass *listener_class = POLKIT_AGENT_LISTENER_CLASS (klass);
  listener_class->initiate_authentication = secure_listener_initiate_authentication;
  listener_class->initiate_authentication_finish =
      secure_listener_initiate_authentication_finish;
}

static void
secure_listener_init (SecureListener *self)
{
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */

static gboolean
on_signal (gpointer user_data)
{
  gtk_main_quit ();
  return G_SOURCE_REMOVE;
}

int
main (int argc, char **argv)
{
  gboolean test_mode = FALSE;
  for (gint i = 1; i < argc; i++)
    {
      if (g_strcmp0 (argv[i], "--test") == 0)
        test_mode = TRUE;
      else if (g_strcmp0 (argv[i], "--version") == 0)
        {
          g_print ("xfce-polkit-agent-secure 1.0\n");
          return 0;
        }
      else if (g_strcmp0 (argv[i], "--help") == 0)
        {
          g_print ("Usage: %s [--test | --version]\n", argv[0]);
          return 0;
        }
    }

  gtk_init (&argc, &argv);

  if (test_mode)
    {
      AuthUI ui = { 0 };
      ui.test_mode = TRUE;
      const gchar *pw = g_getenv ("XFCE_SECURE_PROMPT_TEST_PASSWORD");
      ui.test_password = g_strdup (pw ? pw : "test");
      ui.message = g_strdup (_("Test mode: enter the test password to verify the secure desktop."));
      ui.username = g_strdup (g_get_user_name ());
      build_ui (&ui, _("Password:"), FALSE);
      gtk_main ();
      return 0;
    }

  SecureListener *listener = g_object_new (SECURE_TYPE_LISTENER, NULL);

  /* Register for this login session (fallback: for this user). */
  GError *error = NULL;
  gchar *subject_str;
  const gchar *session_id = g_getenv ("XDG_SESSION_ID");
  if (session_id && *session_id)
    subject_str = g_strdup_printf ("unix-session:%s", session_id);
  else
    subject_str = g_strdup_printf ("unix-user:%u", getuid ());

  PolkitSubject *subject = polkit_subject_from_string (subject_str, &error);
  g_free (subject_str);
  if (!subject)
    {
      g_warning ("xfce-polkit-agent-secure: cannot build subject: %s", error->message);
      g_clear_error (&error);
      gchar *fallback = g_strdup_printf ("unix-user:%u", getuid ());
      subject = polkit_subject_from_string (fallback, &error);
      g_free (fallback);
      if (!subject)
        {
          g_printerr ("xfce-polkit-agent-secure: %s\n", error ? error->message : "unknown error");
          return 1;
        }
    }

  gpointer handle = polkit_agent_listener_register (
      POLKIT_AGENT_LISTENER (listener),
      POLKIT_AGENT_REGISTER_FLAGS_NONE,
      subject,
      "/org/xfce/PolicyKit1/AuthenticationAgent",
      NULL, &error);
  g_object_unref (subject);
  if (!handle)
    {
      g_printerr ("xfce-polkit-agent-secure: failed to register as authentication agent: %s\n",
                  error ? error->message : "unknown error");
      return 1;
    }

  g_unix_signal_add (SIGINT, on_signal, NULL);
  g_unix_signal_add (SIGTERM, on_signal, NULL);
  g_print ("xfce-polkit-agent-secure: registered as Polkit authentication agent\n");

  gtk_main ();

  polkit_agent_listener_unregister (handle);
  g_object_unref (listener);
  return 0;
}
