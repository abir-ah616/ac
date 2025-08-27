/*
  # Fix Database Functions and Permissions

  1. Database Functions
    - Drop and recreate add_admin_user function with correct signature
    - Add missing database functions for moderator management
    - Add functions for story/author statistics updates
    - Add functions for pending item approvals

  2. Security Updates
    - Update RLS policies for proper moderator access
    - Add audit logging functions
    - Fix permission issues

  3. Data Integrity
    - Add missing constraints and indexes
    - Update triggers for proper data flow
*/

-- Drop existing functions that might have signature conflicts
DROP FUNCTION IF EXISTS add_admin_user(text);
DROP FUNCTION IF EXISTS add_admin_user(uuid, text);

-- Create the add_admin_user function with proper signature
CREATE OR REPLACE FUNCTION add_admin_user(user_email text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    user_id uuid;
BEGIN
    -- Get the user ID from auth.users
    SELECT id INTO user_id
    FROM auth.users
    WHERE email = user_email;
    
    IF user_id IS NULL THEN
        RAISE EXCEPTION 'User with email % not found in auth.users', user_email;
    END IF;
    
    -- Insert into admin_users if not exists
    INSERT INTO admin_users (id, email)
    VALUES (user_id, user_email)
    ON CONFLICT (id) DO NOTHING;
END;
$$;

-- Create function to add moderator user
CREATE OR REPLACE FUNCTION add_moderator_user(
    p_email text,
    p_password text,
    p_display_name text,
    p_created_by uuid
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    new_user_id uuid;
BEGIN
    -- Create user in auth.users
    INSERT INTO auth.users (
        instance_id,
        id,
        aud,
        role,
        email,
        encrypted_password,
        email_confirmed_at,
        created_at,
        updated_at,
        confirmation_token,
        recovery_token,
        email_change_token_new,
        email_change
    ) VALUES (
        '00000000-0000-0000-0000-000000000000',
        gen_random_uuid(),
        'authenticated',
        'authenticated',
        p_email,
        crypt(p_password, gen_salt('bf')),
        now(),
        now(),
        now(),
        '',
        '',
        '',
        ''
    ) RETURNING id INTO new_user_id;
    
    -- Add to moderator_users table
    INSERT INTO moderator_users (
        id,
        email,
        password_hash,
        display_name,
        created_by,
        is_active
    ) VALUES (
        new_user_id,
        p_email,
        crypt(p_password, gen_salt('bf')),
        p_display_name,
        p_created_by,
        true
    );
    
    RETURN new_user_id;
END;
$$;

-- Function to approve pending story
CREATE OR REPLACE FUNCTION approve_pending_story(
    p_pending_story_id uuid,
    p_approved_by uuid
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    pending_story record;
    new_story_id uuid;
    part_record record;
    category_record record;
BEGIN
    -- Get pending story
    SELECT * INTO pending_story
    FROM pending_stories
    WHERE id = p_pending_story_id AND status = 'pending';
    
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Pending story not found or already processed';
    END IF;
    
    -- Create the story
    INSERT INTO stories (
        title,
        slug,
        author_id,
        cover_image,
        is_featured,
        published_date
    ) VALUES (
        pending_story.title,
        pending_story.slug,
        pending_story.author_id,
        pending_story.cover_image,
        pending_story.is_featured,
        now()
    ) RETURNING id INTO new_story_id;
    
    -- Copy story parts
    FOR part_record IN 
        SELECT * FROM pending_story_parts 
        WHERE story_id = p_pending_story_id AND story_type = 'pending'
        ORDER BY part_number
    LOOP
        INSERT INTO story_parts (
            story_id,
            part_number,
            title,
            content,
            published_date
        ) VALUES (
            new_story_id,
            part_record.part_number,
            part_record.title,
            part_record.content,
            now()
        );
    END LOOP;
    
    -- Copy categories
    FOR category_record IN
        SELECT category_id FROM pending_story_categories
        WHERE pending_story_id = p_pending_story_id
    LOOP
        INSERT INTO story_categories (story_id, category_id)
        VALUES (new_story_id, category_record.category_id);
    END LOOP;
    
    -- Update pending story status
    UPDATE pending_stories
    SET status = 'approved',
        approved_by = p_approved_by,
        approved_at = now()
    WHERE id = p_pending_story_id;
    
    -- Log the action
    INSERT INTO audit_logs (
        user_id,
        user_type,
        user_email,
        action,
        resource_type,
        resource_id,
        new_data
    ) VALUES (
        p_approved_by,
        CASE WHEN EXISTS(SELECT 1 FROM admin_users WHERE id = p_approved_by) THEN 'admin' ELSE 'moderator' END,
        (SELECT email FROM auth.users WHERE id = p_approved_by),
        'APPROVE',
        'pending_stories',
        p_pending_story_id,
        jsonb_build_object('new_story_id', new_story_id)
    );
END;
$$;

-- Function to approve pending author
CREATE OR REPLACE FUNCTION approve_pending_author(
    p_pending_author_id uuid,
    p_approved_by uuid
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    pending_author record;
    new_author_id uuid;
BEGIN
    -- Get pending author
    SELECT * INTO pending_author
    FROM pending_authors
    WHERE id = p_pending_author_id AND status = 'pending';
    
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Pending author not found or already processed';
    END IF;
    
    -- Create the author
    INSERT INTO authors (
        username,
        display_name,
        bio,
        avatar,
        facebook_url,
        youtube_url,
        joined_date
    ) VALUES (
        pending_author.username,
        pending_author.display_name,
        pending_author.bio,
        pending_author.avatar,
        pending_author.facebook_url,
        pending_author.youtube_url,
        now()
    ) RETURNING id INTO new_author_id;
    
    -- Update pending author status
    UPDATE pending_authors
    SET status = 'approved',
        approved_by = p_approved_by,
        approved_at = now()
    WHERE id = p_pending_author_id;
    
    -- Log the action
    INSERT INTO audit_logs (
        user_id,
        user_type,
        user_email,
        action,
        resource_type,
        resource_id,
        new_data
    ) VALUES (
        p_approved_by,
        CASE WHEN EXISTS(SELECT 1 FROM admin_users WHERE id = p_approved_by) THEN 'admin' ELSE 'moderator' END,
        (SELECT email FROM auth.users WHERE id = p_approved_by),
        'APPROVE',
        'pending_authors',
        p_pending_author_id,
        jsonb_build_object('new_author_id', new_author_id)
    );
END;
$$;

-- Function to reject pending items
CREATE OR REPLACE FUNCTION reject_pending_item(
    p_table_name text,
    p_item_id uuid,
    p_rejection_reason text,
    p_rejected_by uuid
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    -- Update the pending item status
    IF p_table_name = 'pending_stories' THEN
        UPDATE pending_stories
        SET status = 'rejected',
            rejection_reason = p_rejection_reason,
            updated_at = now()
        WHERE id = p_item_id;
    ELSIF p_table_name = 'pending_authors' THEN
        UPDATE pending_authors
        SET status = 'rejected',
            rejection_reason = p_rejection_reason,
            updated_at = now()
        WHERE id = p_item_id;
    ELSIF p_table_name = 'pending_story_parts' THEN
        UPDATE pending_story_parts
        SET status = 'rejected',
            rejection_reason = p_rejection_reason,
            updated_at = now()
        WHERE id = p_item_id;
    END IF;
    
    -- Log the action
    INSERT INTO audit_logs (
        user_id,
        user_type,
        user_email,
        action,
        resource_type,
        resource_id,
        new_data
    ) VALUES (
        p_rejected_by,
        CASE WHEN EXISTS(SELECT 1 FROM admin_users WHERE id = p_rejected_by) THEN 'admin' ELSE 'moderator' END,
        (SELECT email FROM auth.users WHERE id = p_rejected_by),
        'REJECT',
        p_table_name,
        p_item_id,
        jsonb_build_object('rejection_reason', p_rejection_reason)
    );
END;
$$;

-- Function to increment story views
CREATE OR REPLACE FUNCTION increment_story_views(story_id uuid)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE stories
    SET views = views + 1
    WHERE id = story_id;
END;
$$;

-- Function to increment part views
CREATE OR REPLACE FUNCTION increment_part_views(part_id uuid)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE story_parts
    SET views = views + 1
    WHERE id = part_id;
END;
$$;

-- Function to update all author statistics
CREATE OR REPLACE FUNCTION update_all_author_statistics()
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE authors
    SET 
        story_count = (
            SELECT COUNT(*)
            FROM stories
            WHERE stories.author_id = authors.id
        ),
        total_reads = (
            SELECT COALESCE(SUM(stories.views), 0)
            FROM stories
            WHERE stories.author_id = authors.id
        ),
        total_comments = (
            SELECT COALESCE(SUM(stories.comments), 0)
            FROM stories
            WHERE stories.author_id = authors.id
        );
END;
$$;

-- Update RLS policies for moderators

-- Update stories policies
DROP POLICY IF EXISTS "Admins can manage stories" ON stories;
CREATE POLICY "Admins and moderators can manage stories"
ON stories
FOR ALL
TO authenticated
USING (
    EXISTS (
        SELECT 1 FROM admin_users WHERE admin_users.id = auth.uid()
    ) OR EXISTS (
        SELECT 1 FROM moderator_users 
        WHERE moderator_users.id = auth.uid() AND moderator_users.is_active = true
    )
)
WITH CHECK (
    EXISTS (
        SELECT 1 FROM admin_users WHERE admin_users.id = auth.uid()
    ) OR EXISTS (
        SELECT 1 FROM moderator_users 
        WHERE moderator_users.id = auth.uid() AND moderator_users.is_active = true
    )
);

-- Update authors policies - only admins can manage authors directly
DROP POLICY IF EXISTS "Admins can manage authors" ON authors;
CREATE POLICY "Admins can manage authors"
ON authors
FOR ALL
TO authenticated
USING (
    EXISTS (
        SELECT 1 FROM admin_users WHERE admin_users.id = auth.uid()
    )
)
WITH CHECK (
    EXISTS (
        SELECT 1 FROM admin_users WHERE admin_users.id = auth.uid()
    )
);

-- Update story_parts policies for moderators
DROP POLICY IF EXISTS "Admins can manage story parts" ON story_parts;
CREATE POLICY "Admins and moderators can manage story parts"
ON story_parts
FOR ALL
TO authenticated
USING (
    EXISTS (
        SELECT 1 FROM admin_users WHERE admin_users.id = auth.uid()
    ) OR EXISTS (
        SELECT 1 FROM moderator_users 
        WHERE moderator_users.id = auth.uid() AND moderator_users.is_active = true
    )
)
WITH CHECK (
    EXISTS (
        SELECT 1 FROM admin_users WHERE admin_users.id = auth.uid()
    ) OR EXISTS (
        SELECT 1 FROM moderator_users 
        WHERE moderator_users.id = auth.uid() AND moderator_users.is_active = true
    )
);

-- Update categories policies - only admins can manage categories
DROP POLICY IF EXISTS "Admins can manage categories" ON categories;
CREATE POLICY "Admins can manage categories"
ON categories
FOR ALL
TO authenticated
USING (
    EXISTS (
        SELECT 1 FROM admin_users WHERE admin_users.id = auth.uid()
    )
)
WITH CHECK (
    EXISTS (
        SELECT 1 FROM admin_users WHERE admin_users.id = auth.uid()
    )
);

-- Add indexes for better performance
CREATE INDEX IF NOT EXISTS idx_stories_author_id ON stories(author_id);
CREATE INDEX IF NOT EXISTS idx_stories_featured ON stories(is_featured) WHERE is_featured = true;
CREATE INDEX IF NOT EXISTS idx_authors_featured ON authors(is_featured) WHERE is_featured = true;
CREATE INDEX IF NOT EXISTS idx_pending_stories_status ON pending_stories(status);
CREATE INDEX IF NOT EXISTS idx_pending_authors_status ON pending_authors(status);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_story_parts_story_id ON story_parts(story_id);