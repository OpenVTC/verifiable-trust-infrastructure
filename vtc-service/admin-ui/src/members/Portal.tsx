// The member portal shell: sign-in when there is no member session, otherwise
// the member's home (`./Home`) and the pages it links to.

import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { LogOut } from "lucide-react";

import {
  MEMBER_SESSION_EVENT,
  MemberApiError,
  memberFetch,
  postMember,
  vtcDid,
  type MemberMe,
} from "./api";
import { DirectoryPage, EntryPage, MyCardPage } from "./Directory";
import { GroupPage, GroupsPage } from "./Groups";
import { Home } from "./Home";
import { ReposPage } from "./Repos";
import { ElectionPage, ElectionsPage } from "./Elections";
import { BadgePage, BadgesPage, MakeBadgePage } from "./Badges";
import { EventPage, EventsPage, JoinEventPage } from "./Events";
import { BookPage, BookingPageView, PollPage } from "./EventsMore";
import { FeedbackFormPage } from "./EventsProgramme";
import { PaymentsHome } from "./Payments";
import { ResourceView, ResourcesHome } from "./Resources";
import { BoardPage, BoardsPage } from "./Boards";
import { RoomPage, RoomsPage } from "./Rooms";
import { ErrorBoundary } from "@/components/ErrorBoundary";
import { forgetMemberSessionKey } from "@/lib/console-key";
import { forgetSessionKey } from "./oob";
import { SignIn, isJoinIntent } from "./SignIn";
import { CommunityTopbar, fetchCommunityProfile } from "../signin/SignInLayout";
import { chosenLogo } from "@/lib/display-logo";
import { shortenDid } from "@/lib/format";

async function fetchMe(): Promise<MemberMe | null> {
  try {
    return await memberFetch<MemberMe>("/v1/member/me");
  } catch (e) {
    // No session, or no longer an active member: show sign-in.
    if (e instanceof MemberApiError && (e.status === 401 || e.status === 403)) {
      return null;
    }
    throw e;
  }
}

/** The portal's page, from the location hash: `#/rooms`, `#/rooms/<roomId>`,
 *  `#/directory`, `#/directory/<entryId>`, `#/card`, `#/groups`,
 *  `#/groups/<groupId>`, `#/repos`, `#/elections`, `#/elections/<electionId>`,
 *  `#/boards`, `#/boards/<boardId>`, `#/badges`, `#/badges/new`,
 *  `#/badges/<badgeId>`, `#/events`, `#/events/<eventId>`, `#/events/<eventId>/checkin/<challenge>`,
 *  `#/events/join/<code>`, `#/events/polls/<pollId>`, `#/events/feedback/<formId>`, `#/book`,
 *  `#/book/<pageId>`, `#/resources`, `#/resources/<resourceId>`, `#/payments`, else home. */
export type Route =
  | { page: "home" }
  | { page: "badges" }
  | { page: "badge"; badgeId: string }
  | { page: "make-badge" }
  | { page: "events" }
  | { page: "event"; eventId: string; challenge?: string }
  | { page: "join-event"; code: string }
  | { page: "poll"; pollId: string }
  | { page: "feedback-form"; formId: string }
  | { page: "book" }
  | { page: "booking-page"; pageId: string }
  | { page: "resources" }
  | { page: "payments" }
  | { page: "resource"; resourceId: string }
  | { page: "rooms" }
  | { page: "room"; roomId: string }
  | { page: "directory" }
  | { page: "entry"; entryId: string }
  | { page: "card" }
  | { page: "groups" }
  | { page: "group"; groupId: string }
  | { page: "repos" }
  | { page: "elections" }
  | { page: "election"; electionId: string }
  | { page: "boards" }
  | { page: "board"; boardId: string };

export function routeOf(hash: string): Route {
  const path = hash.replace(/^#/, "");
  if (path === "/rooms") return { page: "rooms" };
  if (path === "/repos") return { page: "repos" };
  if (path === "/elections") return { page: "elections" };
  if (path === "/boards") return { page: "boards" };
  const board = /^\/boards\/(brd_[A-Za-z0-9_-]{16,64})$/.exec(path);
  if (board) return { page: "board", boardId: board[1]! };
  if (path === "/badges") return { page: "badges" };
  if (path === "/events") return { page: "events" };
  const poll = /^\/events\/polls\/(pol_[A-Za-z0-9_-]{16,64})$/.exec(path);
  if (poll) return { page: "poll", pollId: poll[1]! };
  const form = /^\/events\/feedback\/(fbk_[A-Za-z0-9_-]{1,64})$/.exec(path);
  if (form) return { page: "feedback-form", formId: form[1]! };
  if (path === "/book") return { page: "book" };
  const bookingPage = /^\/book\/(bkp_[A-Za-z0-9_-]{16,64})$/.exec(path);
  if (bookingPage) return { page: "booking-page", pageId: bookingPage[1]! };
  if (path === "/resources") return { page: "resources" };
  if (path === "/payments") return { page: "payments" };
  const resource = /^\/resources\/(res_[A-Za-z0-9_-]{16,64})$/.exec(path);
  if (resource) return { page: "resource", resourceId: resource[1]! };
  const event = /^\/events\/(evt_[A-Za-z0-9_-]{16,64})$/.exec(path);
  if (event) return { page: "event", eventId: event[1]! };
  const door = /^\/events\/(evt_[A-Za-z0-9_-]{16,64})\/checkin\/([A-Za-z0-9_-]{22,128})$/.exec(path);
  if (door) return { page: "event", eventId: door[1]!, challenge: door[2]! };
  const join = /^\/events\/join\/([A-Za-z0-9_-]{43,86})$/.exec(path);
  if (join) return { page: "join-event", code: join[1]! };
  if (path === "/badges/new") return { page: "make-badge" };
  const badge = /^\/badges\/(bdg_[A-Za-z0-9_-]{16,64})$/.exec(path);
  if (badge) return { page: "badge", badgeId: badge[1]! };
  const election = /^\/elections\/([A-Za-z0-9._-]{1,128})$/.exec(path);
  if (election) return { page: "election", electionId: election[1]! };
  if (path === "/directory") return { page: "directory" };
  if (path === "/card") return { page: "card" };
  if (path === "/groups") return { page: "groups" };
  const group = /^\/groups\/(grp_[A-Za-z0-9_-]{16,64})$/.exec(path);
  if (group) return { page: "group", groupId: group[1]! };
  const entry = /^\/directory\/(dir_[A-Za-z0-9_-]{16,64})$/.exec(path);
  if (entry) return { page: "entry", entryId: entry[1]! };
  const m = /^\/rooms\/(.+)$/.exec(path);
  if (m) {
    try {
      const roomId = decodeURIComponent(m[1]!);
      if (roomId.startsWith("did:")) return { page: "room", roomId };
    } catch {
      // A malformed address is the home page.
    }
  }
  return { page: "home" };
}

function useRoute(): Route {
  const [route, setRoute] = useState(() => routeOf(window.location.hash));
  useEffect(() => {
    const on = () => setRoute(routeOf(window.location.hash));
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return route;
}

export function Portal() {
  const qc = useQueryClient();
  const route = useRoute();
  const me = useQuery({ queryKey: ["member-me"], queryFn: fetchMe });
  const profile = useQuery({
    queryKey: ["community-profile"],
    queryFn: fetchCommunityProfile,
    staleTime: Infinity,
  });

  const signOut = async () => {
    try {
      await postMember("/v1/member/sign-out");
    } finally {
      // A wallet sign-in's browser key ends with the session (base design §13.5).
      forgetSessionKey();
      await forgetMemberSessionKey();
      qc.setQueryData(["member-me"], null);
      qc.removeQueries({ queryKey: ["member-passkeys"] });
    }
  };

  // A member route refused this session (#2612): re-read who is signed in. If
  // the session is gone, `fetchMe` answers null and sign-in shows, saying why.
  // Only while signed in, so a refusal on the sign-in page reads nothing.
  const [sessionEnded, setSessionEnded] = useState(false);
  const signedIn = Boolean(me.data);
  useEffect(() => {
    if (!signedIn) return;
    const recheck = () => {
      void (async () => {
        await qc.invalidateQueries({ queryKey: ["member-me"] });
        if (!qc.getQueryData(["member-me"])) {
          setSessionEnded(true);
          qc.removeQueries({ queryKey: ["member-passkeys"] });
        }
      })();
    };
    window.addEventListener(MEMBER_SESSION_EVENT, recheck);
    return () => window.removeEventListener(MEMBER_SESSION_EVENT, recheck);
  }, [signedIn, qc]);
  useEffect(() => {
    if (signedIn) setSessionEnded(false);
  }, [signedIn]);

  const communityName = me.data?.community.name ?? profile.data?.name;
  const logoUrl = (me.data ? chosenLogo(me.data.community) : null) ?? profile.data?.logoUrl;

  return (
    <>
      <a className="skip" href="#main">
        Skip to content
      </a>
      <CommunityTopbar communityName={communityName} logoUrl={logoUrl} tag="Members">
        {me.data && (
          <div className="topbar-user">
            <code title={me.data.did}>{shortenDid(me.data.did)}</code>
            <button type="button" className="btn btn-ghost btn-sm" onClick={signOut}>
              <LogOut size={14} aria-hidden="true" /> Sign out
            </button>
          </div>
        )}
      </CommunityTopbar>

      {me.isPending ? (
        <main className="signin" id="main">
          <p className="muted">Checking your session…</p>
        </main>
      ) : me.isError ? (
        <main className="signin" id="main">
          <div className="alert" role="alert">
            <p className="alert-title">The portal couldn't reach this community.</p>
            <p>{(me.error as Error).message}</p>
          </div>
        </main>
      ) : !me.data || isJoinIntent() ? (
        // The join page shows even to a signed-in member: joining again with a
        // separate identity starts here, and only the wallet can offer it.
        <SignIn communityName={communityName} signedInAs={me.data?.did} sessionEnded={sessionEnded} />
      ) : (
        // A render-time throw on one page draws an alert in its place under a
        // top bar that still works; moving to another page clears it (#2605).
        <ErrorBoundary resetKey={route} variant="alert">
          <SignedIn me={me.data} route={route} />
        </ErrorBoundary>
      )}
    </>
  );
}

/** A signed-in member's pages. The room and repository pages need the
 *  community's DID: the member's wallet holds them to the portal that DID's
 *  document names. */
function SignedIn({ me, route }: { me: MemberMe; route: Route }) {
  const walletPage =
    route.page === "rooms" ||
    route.page === "room" ||
    route.page === "repos" ||
    route.page === "elections" ||
    route.page === "election" ||
    route.page === "board";
  const host = useQuery({
    queryKey: ["community-did"],
    queryFn: async () => me.community.did ?? (await vtcDid()),
    staleTime: Infinity,
    enabled: walletPage,
  });
  if (route.page === "home") return <Home me={me} />;
  if (route.page === "directory") return <DirectoryPage />;
  if (route.page === "entry") return <EntryPage entryId={route.entryId} />;
  if (route.page === "card") return <MyCardPage />;
  if (route.page === "groups") return <GroupsPage />;
  if (route.page === "group") return <GroupPage groupId={route.groupId} />;
  if (route.page === "boards") return <BoardsPage />;
  if (route.page === "badges") return <BadgesPage />;
  if (route.page === "badge") return <BadgePage badgeId={route.badgeId} />;
  if (route.page === "make-badge") return <MakeBadgePage />;
  if (route.page === "events") return <EventsPage />;
  if (route.page === "event") return <EventPage eventId={route.eventId} challenge={route.challenge} />;
  if (route.page === "join-event") return <JoinEventPage code={route.code} />;
  if (route.page === "poll") return <PollPage pollId={route.pollId} />;
  if (route.page === "feedback-form") return <FeedbackFormPage formId={route.formId} />;
  if (route.page === "book") return <BookPage />;
  if (route.page === "booking-page") return <BookingPageView pageId={route.pageId} />;
  if (route.page === "resources") return <ResourcesHome />;
  // Reads without the wallet; only enrolling this browser needs the community's DID.
  if (route.page === "payments") return <PaymentsHome hostDid={host.data} member={me.did} />;
  if (route.page === "resource") return <ResourceView resourceId={route.resourceId} />;
  // A board reads without the wallet; only its vote buttons need the community's DID.
  if (route.page === "board") return <BoardPage boardId={route.boardId} hostDid={host.data} member={me.did} />;
  if (!host.data) {
    return (
      <main className="home" id="main">
        <p className="muted">{host.isError ? (host.error as Error).message : "Loading…"}</p>
      </main>
    );
  }
  if (route.page === "repos") return <ReposPage hostDid={host.data} member={me.did} />;
  if (route.page === "elections") return <ElectionsPage hostDid={host.data} member={me.did} />;
  if (route.page === "election") {
    return <ElectionPage hostDid={host.data} member={me.did} electionId={route.electionId} />;
  }
  return route.page === "rooms" ? (
    <RoomsPage hostDid={host.data} member={me.did} />
  ) : (
    <RoomPage hostDid={host.data} roomId={route.roomId} />
  );
}
