//! Joining two contact cards into one, and moving everything that pointed at
//! the second card over to the first.
//!
//! Core owns what the joined card holds ([`sealbook_core::contact_merge`]); this
//! reads the model and returns the writes the outbox queues, as [`crate::trash`]
//! does. The second card goes to the trash rather than being deleted, so a merge
//! that was a mistake is undone by restoring it.

use sealbook_core::{chat_repoint, contact_merge, contact_repoint, CoreError, PendingWrite};

use crate::edits::Editor;
use crate::model::VaultModel;
use crate::trash;

/// The writes that make `other_id` part of `primary_id`: the joined card, every
/// other card and conversation re-pointed at it, and `other_id` in the trash.
///
/// Both must be readable cards that are not already in the trash.
pub fn merge_contacts(
    editor: &Editor<'_>,
    model: &VaultModel,
    primary_id: &str,
    other_id: &str,
    now: &str,
) -> Result<Vec<PendingWrite>, CoreError> {
    let card = |id: &str| {
        model
            .contacts()
            .find(|card| card.id == id && card.readable && card.trashed_at.is_none())
    };
    let (Some(primary), Some(other)) = (card(primary_id), card(other_id)) else {
        return Err(CoreError::Misuse {
            detail: "both cards to merge must be readable and not in the trash".into(),
        });
    };
    if primary_id == other_id {
        return Err(CoreError::Misuse {
            detail: "a card cannot be merged into itself".into(),
        });
    }

    let mut writes = vec![editor.contact(primary_id, &contact_merge(primary, other))?];

    for third in model.contacts() {
        if !third.readable || third.id == primary_id || third.id == other_id {
            continue;
        }
        if let Some(draft) = contact_repoint(third, other_id, primary_id) {
            writes.push(editor.contact(&third.id, &draft)?);
        }
    }

    for chat in model.chat_conversations().filter(|chat| chat.readable) {
        if let Some(draft) = chat_repoint(chat, other_id, primary_id) {
            writes.push(editor.chat_conversation(&chat.id, &draft)?);
        }
    }

    writes.extend(trash::trash(editor, model, other_id, now)?);
    Ok(writes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edits::new_id;
    use sealbook_core::{
        outbox_push, CoreChannelKind, CoreChatConversationDraft, CoreChatParticipant,
        CoreContactChannel, CoreContactDraft, CoreContactProfile, CoreProfilePerson, LocalVault,
        Outbox,
    };

    const NOW: &str = "2026-12-01T10:00:00Z";

    fn draft(name: &str, email: &str, links: &[(&str, &str)]) -> CoreContactDraft {
        let mut profile = CoreContactProfile::default();
        for (kind, id) in links {
            let person = CoreProfilePerson {
                name: format!("linked {id}"),
                contact_id: Some((*id).into()),
                ..Default::default()
            };
            match *kind {
                "family" => profile.family.push(person),
                _ => profile.friends.push(person),
            }
        }
        CoreContactDraft {
            name: name.into(),
            emails: vec![CoreContactChannel {
                kind: CoreChannelKind::Home,
                label: None,
                value: email.into(),
                extra: None,
            }],
            profile: Some(profile),
            ..Default::default()
        }
    }

    struct Fixture {
        vault: LocalVault,
        outbox: Outbox,
        model: VaultModel,
    }

    impl Fixture {
        fn new() -> Self {
            let vault = LocalVault::default();
            let outbox = Outbox::default();
            let model = VaultModel::rebuild(&vault, &outbox);
            Self {
                vault,
                outbox,
                model,
            }
        }

        fn apply(&mut self, writes: Vec<PendingWrite>) {
            let ids: Vec<String> = writes.iter().map(|write| write.id.clone()).collect();
            for write in writes {
                self.outbox = outbox_push(&self.outbox, write);
            }
            self.model.update(&self.vault, &self.outbox, &ids, false);
        }

        fn editor(&self) -> Editor<'_> {
            Editor::new(&self.vault, NOW)
        }
    }

    #[test]
    fn a_merge_joins_the_cards_repoints_what_linked_to_the_second_and_trashes_it() {
        let (ada, dup, bee, cy, chat) = (new_id(), new_id(), new_id(), new_id(), new_id());
        let mut fx = Fixture::new();
        let writes = vec![
            fx.editor()
                .contact(&ada, &draft("Ada", "ada@example.com", &[("family", &bee)]))
                .unwrap(),
            fx.editor()
                .contact(
                    &dup,
                    &draft("Ada L", "ada@work.example", &[("friends", &cy)]),
                )
                .unwrap(),
            // Bee linked to both cards, and Cy only to the duplicate.
            fx.editor()
                .contact(
                    &bee,
                    &draft(
                        "Bee",
                        "bee@example.com",
                        &[("family", &ada), ("family", &dup)],
                    ),
                )
                .unwrap(),
            fx.editor()
                .contact(&cy, &draft("Cy", "cy@example.com", &[("friends", &dup)]))
                .unwrap(),
            fx.editor()
                .chat_conversation(
                    &chat,
                    &CoreChatConversationDraft {
                        title: "Ada".into(),
                        participants: vec![CoreChatParticipant {
                            id: "p1".into(),
                            name: "Ada".into(),
                            contact_id: Some(dup.clone()),
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                )
                .unwrap(),
        ];
        fx.apply(writes);

        let merge = merge_contacts(&fx.editor(), &fx.model, &ada, &dup, NOW).unwrap();
        fx.apply(merge);

        let live = |id: &str| fx.model.contacts().find(|c| c.id == id).unwrap();
        let emails: Vec<_> = live(&ada).emails.iter().map(|c| c.value.clone()).collect();
        assert_eq!(emails, ["ada@example.com", "ada@work.example"]);
        let ada_profile = live(&ada).profile.clone().unwrap();
        assert_eq!(ada_profile.family.len(), 1, "Bee");
        assert_eq!(ada_profile.friends.len(), 1, "Cy, carried over");

        let bee_links: Vec<_> = live(&bee)
            .profile
            .as_ref()
            .unwrap()
            .family
            .iter()
            .filter_map(|p| p.contact_id.clone())
            .collect();
        assert_eq!(bee_links, vec![ada.clone()], "one link, to the kept card");
        let cy_links: Vec<_> = live(&cy)
            .profile
            .as_ref()
            .unwrap()
            .friends
            .iter()
            .filter_map(|p| p.contact_id.clone())
            .collect();
        assert_eq!(cy_links, vec![ada.clone()]);

        assert!(live(&dup).trashed_at.is_some());
        assert!(trash::hidden(&fx.model).contains(&dup));
        let chat = fx
            .model
            .chat_conversations()
            .find(|c| c.id == chat)
            .unwrap();
        assert_eq!(
            chat.participants[0].contact_id.as_deref(),
            Some(ada.as_str())
        );
    }

    #[test]
    fn a_merge_that_cannot_be_made_writes_nothing() {
        let (ada, dup) = (new_id(), new_id());
        let mut fx = Fixture::new();
        let write = fx
            .editor()
            .contact(&ada, &draft("Ada", "a@example.com", &[]))
            .unwrap();
        fx.apply(vec![write]);
        let write = fx
            .editor()
            .contact(&dup, &draft("Dup", "d@example.com", &[]))
            .unwrap();
        fx.apply(vec![write]);

        assert!(merge_contacts(&fx.editor(), &fx.model, &ada, &ada, NOW).is_err());
        assert!(merge_contacts(&fx.editor(), &fx.model, &ada, &new_id(), NOW).is_err());
        let trash_dup = trash::trash(&fx.editor(), &fx.model, &dup, NOW)
            .unwrap()
            .unwrap();
        fx.apply(vec![trash_dup]);
        assert!(merge_contacts(&fx.editor(), &fx.model, &ada, &dup, NOW).is_err());
    }
}
